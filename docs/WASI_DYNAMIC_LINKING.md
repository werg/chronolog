# Dynamic linking in WASI processes

A process can load shared libraries while it runs: a dynamic main program calls `dlopen`, `dlsym`, `dlclose` and `dlerror`, and the host loads side modules (`.so` files) from the process's files, `/pkg` included. CPython uses this to import C and C++ extension modules. Both hosts support it, the one-shot runner and the proc-tree, and a resumed, forked or replayed process has the same modules at the same addresses.

The ABI is LLVM's (`dylink.0`, as `wasm-ld -shared` writes it), which Emscripten also uses. The main program differs from Emscripten's: it is an ordinary executable, not position-independent, because wasi-sdk's `libc.a` is not built `-fPIC`. A `-pie` main pulls in the sysroot's `libc.so` and `libdl.so` instead, and wasi-libc's `dlopen` only looks up libraries that a component linker registered before start (`__wasm_set_libraries`, the model of `wasm-tools component link` and componentize-py). Here the host does the loading.

## Build flags (wasi-sdk 34, clang 23)

**Main program.** Link everything a side module may call into the main, and export all of it:

```sh
clang --target=wasm32-wasip1 [-fwasm-exceptions] [-mllvm -wasm-enable-sjlj] … -o main.wasm \
  -Wl,--export-all -Wl,--export-table -Wl,--growable-table \
  -Wl,--allow-undefined-file=chronolog-dl.syms \
  -Wl,--whole-archive -lc [-lsetjmp] [-lc++ -lc++abi -lunwind] <compiler-rt builtins> -Wl,--no-whole-archive
```

`chronolog-dl.syms` lists four lines: `dlopen`, `dlsym`, `dlclose`, `dlerror`. They stay undefined and become imports from `env`, which the host provides. Do not link `-ldl`: wasi-libc's `libdl.a` defines weak stubs that would replace the imports. `--export-all` also exports `memory`, `__stack_pointer`, `__heap_base`, `aligned_alloc` and the exception tags (`__cpp_exception`, `__c_longjmp`), and `--export-table` exports `__indirect_function_table`. The host needs all of these. `--whole-archive` matters because a side module can only use the libc, libc++ and compiler-rt (`long double`, 128-bit integers) functions that the main contains. Use neither `-pie` nor `-shared` for the main.

**Side module.** Compile position-independent code and link it without any library:

```sh
clang --target=wasm32-wasip1 -fPIC [-fvisibility=default] [-fwasm-exceptions] [-mllvm -wasm-enable-sjlj] -c x.c
clang --target=wasm32-wasip1 -shared -nostdlib -Wl,--no-entry -Wl,--unresolved-symbols=import-dynamic \
  -Wl,--export=__wasm_call_ctors -o x.so x.o …
```

wasi-sdk compiles with hidden visibility by default, and hidden symbols are not exported. Python's `PyMODINIT_FUNC` marks the init function visible, so an extension module needs nothing more. A library whose symbols other code finds with `dlsym` needs `-fvisibility=default`. `--export=__wasm_call_ctors` lets the host run C++ static constructors and `__attribute__((constructor))` functions. Without it they never run. Every object linked into a side module must be built with `-fPIC`; static libraries from the sysroot are not. Use the same exception flags as the main, since the module shares its exception tags. A side module may list other side modules it needs (`-lfoo` against `libfoo.so`, recorded in `dylink.0` as `needed_dynlibs`). A side module that calls `dlopen` and the others needs nothing more, since `--unresolved-symbols=import-dynamic` makes them `env` imports; do not link `-ldl` into it either.

## The host's dl calls

The host defines `env.dlopen(path, flags) -> handle`, `env.dlsym(handle, name) -> address`, `env.dlclose(handle) -> int` and `env.dlerror() -> char*`, with musl's semantics except where noted below. A main or a side module may import any subset of the four (CPython's dynload never calls `dlclose`); a main that imports any of them is a dynamic main. Each must have exactly this signature (all `i32`), or the module is refused.

A side module that loads libraries itself (matplotlib's `_tkagg` does) gets the same four calls, bound by the host directly as for the main, never resolved from another module's exports. They act on the process's one loader: one handle table, so a library it opens has the same handle the main gets for that path, and one `dlerror` slot, so an error it leaves is what the next `dlerror` from any module returns. Its loads are recorded in the same loaded set and restored the same way. Only direct calls bind this way: a side module that takes the address of a dl call (`GOT.func.dlopen`) resolves it like any other function and, since no module exports one, is refused.

- **dlopen.** The host resolves `path` in the process's file view, the same view `path_open` uses: the drive, `/pkg/<name>`, relative to the process's starting directory (wasi-libc keeps later `chdir`s to itself). A path without `/` is looked up in each directory of the process's `LD_LIBRARY_PATH`. The host reads the file once and pins the module by the SHA-256 of its bytes. After that, the process runs those bytes, even if the file changes or disappears. A path that is already loaded returns the same handle with a higher reference count. `needed_dynlibs` load first, in order, from the requesting module's directory and then `LD_LIBRARY_PATH`. `RTLD_NOW` and `RTLD_LAZY` behave alike, because every import is bound when the module is loaded. `RTLD_GLOBAL` makes the module's exports available to modules loaded later. `RTLD_LOCAL` (the default, and Python's) does not. `RTLD_NOLOAD` answers a handle only for a loaded module. `dlopen(NULL)` answers a handle for the main. Handles are small integers: the main is 1, side modules count up from 2.
- **Symbol resolution.** A side module's `env.<name>` functions and globals other than the four dl calls, and its `GOT.*` entries, resolve in this order: the main's exports, then the modules loaded with `RTLD_GLOBAL` in load order, then the module itself and its `needed_dynlibs`, breadth first. A function import must come from a module that is instantiated before this one. No import may name the host's own globals and functions (`__chronolog_*`, `__asyncify_*`, `asyncify_*`), and `dlsym` never answers them. Then:
  - `GOT.mem.<name>` gets the symbol's address: a main export's value, or a side export's value plus that module's memory base.
  - `GOT.func.<name>` gets a table slot. A function of the main that the main's own table holds keeps that slot, so its address is the same in every module. The host appends any other function the first time any module asks for it, and reuses that slot afterwards.
  - Exception tags (`env.__cpp_exception`, `env.__c_longjmp`) are the main's tags of the same name (see below). A side module that defines its own tags is refused.

  If any name is unresolved, `dlopen` fails before it changes anything, and `dlerror` names the missing symbol.
- **Memory and table.** The module's data goes at an address the host gets from the main's `aligned_alloc(2^mem_p2align, mem_size)`, a call into the guest that is metered like any other. The table grows by `table_size` at a `2^table_p2align` boundary. The host copies the data segments, zeroes the rest of `mem_size`, and runs the module's `__wasm_apply_global_relocs`, `__wasm_apply_data_relocs` and then `__wasm_call_ctors`, in that order, the libraries a module needs first. wasm-ld makes `__wasm_apply_global_relocs` when one file of the module reaches a global of another through the GOT: it sets those internal GOT entries from `__memory_base` and `__table_base`, and only the start function calls it, so the host exports it under its own name. This code cannot stop the process: a resident process does not suspend inside it. An exception that escapes it traps, as at the entry. The module's start function and active data segments are removed before instantiation, so they never run. A later instantiation, after a resume, therefore cannot overwrite memory, and the module's globals, the internal GOT entries among them, come from the checkpoint. The start function may only be wasm-ld's: `__wasm_apply_global_relocs`, `__wasm_init_memory` (which zeroes the bss, as the host already did), or `__wasm_start` calling the first and then the second. Any other start function is refused.
- **dlsym.** It answers from the handle's exports: a function becomes a table slot, allocated as for `GOT.func`, and data becomes an address. `RTLD_DEFAULT` (0) searches the main and the `RTLD_GLOBAL` modules. A missing symbol answers 0 and sets `dlerror`.
- **dlclose.** It lowers the reference count and returns 0. As in musl, nothing is unloaded: memory, table slots and addresses stay valid.
- **dlerror.** It returns the last error once, then `NULL`. The message lives in a 256-byte buffer that the host allocates with the main's `aligned_alloc` on first use.
- **Fuel.** A load costs `HOST_CALL_FUEL + hostBytesFuel(module bytes)`. Relocation and constructor code is metered as it runs. Each `dlsym` costs one host call plus the bytes of its name. A refused call is charged the same.
- **Errors.** Every failure returns `NULL` from `dlopen` and sets `dlerror`, as `<path>: <reason>`: a missing or unreadable file, bad magic, a missing `dylink.0`, a forbidden import, a start function other than wasm-ld's, an unresolved symbol, a symbol whose provider gives it another type than the module imports (`symbol of another type: <name>`, found by instantiating a module that imports only that function, so every engine names the same one), an over-limit size (or more than 1,024 loaded modules), a refused tag, a module the compiler refuses, or, in a proc-tree process, a main without a compiler profile. These are deterministic results of the file view and the descriptor. A module the host cannot fetch (`MissingDependencyError`), or any other device fault while loading or building, is a host interruption, not a guest error.
- **Unimplemented WASI functions.** `--export-all` links all of libc, so a dynamic main imports WASI functions that no program calls, such as `fd_renumber`. Those a host does not implement answer `ENOSYS`.

## Exceptions across modules

Every module of a process is lowered as in [exceptions](WASI_PROCESSES.md#exceptions), with three differences:

- **Tag identity.** A shared tag's number comes from its name: the top bit set, over the first 31 bits of `SHA-256("chronolog-wasm-tag:" + name)`. The main numbers its exported tags this way, and a side module its imported tags, so all modules encode `tag << 32 | payload` the same way, and a side module compiles without knowing the main. A tag the main does not export keeps its index plus one.
- **Shared in-flight exception.** There is one in-flight exception global for the whole process. The main defines and exports it (`__chronolog_exn`), and side modules import it.
- **Calls across modules.** A call to an `env` function import may throw, so it gets the same check as a call to a function that may throw. Only the process entry (`_start`) traps when an exception escapes it. Other exports are called by the other modules and let the exception through.

A C++ exception thrown in an extension and caught by the main, or in the reverse direction, and a `longjmp` across modules, therefore behave as within one module.

## Children

A dynamic main that a process spawns (`posix_spawn` of `/pkg/<name>`, as CPython's `subprocess` and pip's build isolation do) gets the same `dl` calls, in a one-shot run and in a proc-tree process alike. It resolves libraries in the same file view, with the environment and working directory it was spawned with (by default its parent's, so the parent's `LD_LIBRARY_PATH`), and pins each by its hash. A child runs to completion inside its parent's step, so it never stops: it loads its side modules as a one-shot run does, compiling them itself. Its loaded set ends with it.

## Process state

The loaded set is part of the process state and its checkpoint: for each module, in load order, its path, content hash, the commitment of its resident build, whether it is global, its reference count, memory base, table base, needed modules, how each import was bound, and its mutable globals; and for the process, the table slots given out for `GOT.func` and `dlsym`, the table size, the `dlerror` buffer and any pending message.

A resume, a fork or a replay re-instantiates the main and then each module in load order, with the recorded bases and slots. It does not copy data, relocate or run constructors again: the memory image already holds their effects. The table is rebuilt from the same entries, so a function pointer saved in memory still names the same function. Two replicas that run the same operations load the same bytes at the same addresses. A trusting replica checks the step's reads as usual, which include the files that `dlopen` read.

## Instrumentation and suspension across modules

A side module is a program like the main. It is lowered, metered and, in a proc-tree process, made resumable, once per content hash. The compiled module is cached by `(hash, compiler version)` and does not depend on the main.

A one-shot run compiles side modules itself. A proc-tree process builds each side module when its `dlopen` first reads the bytes, so a library that a package install writes to the drive after the process started loads like any other; nothing is admitted per library. The build is derived from the bytes and the main program's pinned profile alone: `compileWasmContinuationSide(main, bytes)` compiles with `side: true`, the main's memory, stack and counter limits, and the compiler, `polls` and `optimize` its `profile` records (docs/WASM_CONTINUATIONS.md). The descriptor pins the main program and therefore its profile. Reading the bytes needs the same authority as reading the file, and the bytes are pinned by their hash.

Every executing replica that runs the step makes the same build and keeps it cached by bytes and profile. The step stores each build it loaded in the content-addressed store and links it from the checkpoint (`linkRoot`), so a resume, fork or replay restores the builds the checkpoint names instead of building again, after checking that each was built from the module's bytes with the main's profile and limits and is the program the checkpoint committed to. A trusting replica reads the same checkpoint and needs no compiler. A main whose program has no profile cannot load libraries in a proc-tree process: its `dlopen` fails. A build the compiler refuses fails the `dlopen` like any refused module. A device fault while building (a store not loaded yet, memory the host could not allocate, the compiler missing or aborting) never becomes an outcome: it interrupts the step, which runs again.

A build is a derivation too, so it outlives the run and moves between devices like one. `buildKey({ format, source, profile, limits })` (`packages/materializer/src/program-builds.ts`) names any build: the SHA-256 of the canonical record of its format (`chronolog-build/<kind>/v<n>`), its source's hash, the compiler with every option that changes its output, and its limits. A continuation program, main, job or side module, has the key `continuationBuildKey(sourceHash, options)` (`chronolog-build/wasm-continuation/v1`). It covers the options `compileWasmContinuation` takes, with defaults filled in: transform, compiler, `polls`, `optimize`, `allowWasi`, `side`, and the memory, stack and counter limits. A side module's key is `sideBuildKey(main, sourceHash)`, the same key with the main's limits and profile. A program taken under a key is checked first (`isContinuationBuildOf`): its source, transform, compiler profile and limits, and its bytes, which must hash to its module hash. If any of these differs, or the program does not parse, it is compiled instead. Nothing a program records shows that its bytes came from its source, so a build taken unverified is trusted exactly as far as its claimers are. That is why the verification policy below applies.

A runner given `ProgramBuilds` asks it for each side module's key before compiling. It reads the program synchronously inside `dlopen`, and a node this device lacks interrupts the step, which runs again once the node is fetched. Whatever the run compiled it hands back (`built`), stored as a program, once the run ends, or at the next run if an interruption cut it short. A main, job or `io` build goes through `buildContinuationProgram`, or through a session's `buildContinuation(at, source, options)`, which fetches from the log as needed and returns the program, its reference, its key and whether it was compiled. A session gives its derivation tables, and anyone through `programBuilds({ domain, topic })`, `ProgramBuilds` with these rules:

- **Own builds first.** It keeps the builds this device made in its local store (`b/<key>`), and reopening restores them.
- **Claims.** A device that attests (`modules.derive.attest`) claims its builds on a public domain with its next attestations. Each claim is an execution claim: its derivation is the key, its output is the program and its runtime is the build format. The fact declares the program, so the program goes to the log with it. A device that does not attest claims nothing.
- **Trusted claims.** Under `trust`, a build is taken instead of compiled when enough trusted signers (`threshold`, `derivation_deciders`) claimed it alike. Claims from signers it does not trust are not taken, and neither are claims its trusted signers disagree on.
- **Verification.** The verification policy (`modules.derive.verify`, as for a checkpoint: lazy unless set) picks builds to compile anyway. A device that compiles a build someone claimed with another program reports an `overturn` (`derivationEvidence`) and keeps its own.

A build cannot change an outcome: the step's output and checkpoint are those of the program the key names, and a checkpoint links the builds it loaded as before. Taking a claimed build saves only the compile; a wrong claim costs a compile and a report. These cover it:

- `packages/peer-session/src/log-side-builds.test.ts`: side modules, untrusted and disputed claims, and a main `io` build through the session.
- The build test in `packages/materializer/src/wasm-dynamic-linking.test.ts`.

A one-shot run's program is a build too (`chronolog-build/wasi-proc-v3/v1`, `wasiProcV3BuildKey(sourceHash, { maxMemoryBytes, lowering })`): its source with exception handling lowered (`none`, `static`, or `main` for a dynamic main) and metered. For a large program that work is most of a cold start: for a 9.3 MB dynamic CPython, about 1.5 s of lowering and 0.7 s of metering, against about 40 ms for the engine's own compile. `executeWasiProcV3` takes `programBuilds` (`WasiProgramBuilds`; a derivation table passes its session's `ProgramBuilds`, under the rules above). When its memory cache misses, the run stops before the program compiles, asks `find` for the key, and runs again with the answer, as it does for an asynchronous compile. It takes the stored build if it can read it, and otherwise lowers and meters the source. Every build it made is stored and handed to `built` when the run ends. A refused build is never kept. The compile budget is checked on the program the run uses, whether it was taken or made, so a refusal is the same either way. A one-shot build records nothing but its bytes, so nothing about it can be checked against its source: an executing device takes only its own builds, and a trusting device takes a build only from signers it trusts with the run's outcome anyway, under the verification policy. On a reducer worker, `find` and `built` are host reads of the session (`programBuild`), and the build's bytes are among the job's durable writes. `WASI_PROC_V3_BUILDER` names the lowering and metering; a change to either that changes a build's bytes needs a new one, or devices would take builds they kept under the old one (the build test pins a build's digest). These cover it:

- `packages/materializer/src/wasi-proc-v3-builds.test.ts`: the same outcome, reads and fuel cold, warm and restored, a build that cannot be read, refusals, the pinned build, and the worker's host reads.
- `packages/peer-session/src/log-oneshot-builds.test.ts`: a device's own build after a reload, an executing device that ignores others' claims, and a verifying device that reports a wrong one.

- **Metering.** One fuel counter, one call-depth counter and one grow-refused flag serve the whole process. The main defines them, and a side module's instrumentation imports them (`env.__chronolog_fuel`, `env.__chronolog_depth`, `env.__chronolog_grow_refused`) instead of defining its own. A side module's `memory.grow` acts on the main's memory and is metered and clamped in the same way.
- **Suspension anywhere.** A side module can be on the stack when the process stops. An extension calls back into the main, through the Python C API or libc, and that code can wait for input or run out of a quantum. So suspension is not restricted to the main. Every module is made resumable with the same Asyncify transform. A dynamic main exports the transform's state and data (`__asyncify_state`, `__asyncify_data`) and its Asyncify stack, and a side module imports all three, as Binaryen's `asyncify-relocatable` does for Emscripten. An unwind therefore saves the frames of every module into one stack, and a rewind restores them in order.
- **Cross-module calls.** In the main, an indirect call may reach a side module, so with polls `io` it counts as a call that can stop. In a side module, a call to an `env` import is such a call. A program without `env.dlopen` keeps the existing, narrower analysis.
- **Fuel slices.** Under polls `io+fuel` a side module stops at fuel slices like its main: it imports the main's slice mark (`env.__chronolog_continuation_slice`) and, after each such stop, calls the main's signal routine (`env.__chronolog_continuation_signals`), which a dynamic main always exports (it raises the queued signals through the main's `raise`, or does nothing). A loop inside an extension is therefore stoppable, and Ctrl-C reaches the interpreter's handler at the extension's next stop.
- **Checkpoint contents.** The checkpoint holds the single memory image, the single Asyncify stack, the mutable globals of every module (keyed by load position) and the loaded set. Restoring re-instantiates the modules and then rewinds.

Two other designs were rejected:

- **Relinking at each `dlopen`.** Merging the main and its side modules into one module would keep the single-module machinery, but every `dlopen` would recompile and re-transform the whole interpreter. Importing numpy loads about ten extensions.
- **Stopping only in the main.** This is only sound if no side-module frame can be on the stack at a stop, and callbacks into the main make that false.

## Refused

These modules are refused:

- a side module that imports anything other than `env.*`, `GOT.mem.*` and `GOT.func.*`, or a reserved name
- a main or side module whose dl call has another signature
- one that defines exception tags, a memory or a table
- one that uses threads, shared memory or a second memory
- one with a passive data segment, a data segment not at `__memory_base`, or an initializer that reads a global the module defines
- one whose `dylink.0` asks for more memory or table space than the process limits allow
- a main without the exports listed above

A one-shot run or a process that never calls `dlopen` is unaffected.
