# Chronolog Wasm Execution Rules (`chronolog-wasm-rules/v3`)

`chronolog-wasm-rules/v3` defines the deterministic meaning of a WebAssembly module executed in Chronolog. Any engine — the pausing compiler (`wasm-pausing.ts`), the canonical bytecode meter (`wasm-instrumentation.ts`), its form with less to do (`wasm-tight.ts`), the reference in Rust (`proofs/system/core`, `wasmi`), or the lowering of the prover (`proofs/system/compiler`) — is conforming if and only if it produces the exact same admission decision, observable results, memory, NaN bit patterns, fuel consumption, and outcomes defined here.

A proved run names these rules and its module ([RUN_STATEMENT.md](RUN_STATEMENT.md)). Nothing outside of an engine names the bytes that it rewrites a module to.

## 1. Admission and rejection

A module must validate under WebAssembly 2.0 with:
- **Admitted proposals:** MVP, mutable globals, sign-extension, non-trapping float-to-int, multi-value, bulk memory (memory/data operations only), reference types (`select t`, `ref.*`, `table.get`/`table.set`), and **fixed-width 128-bit SIMD** (`v128` = `0x7b`, `0xfd` opcodes `0x00..=0xff`).
- **Refused:** relaxed SIMD (`0xfd` sub-opcodes `>= 0x100`, rejected as `relaxed_simd`), threads/atomics (`0xfe`), shared memory, memory64, multi-memory (except internal `fixedMemories`), tail calls, GC, raw exception handling (`section 13`, tag imports/exports; exceptions are lowered via `chronolog-wasm-exception-lowering/v1` before admission), start functions (`section 8`), and table bulk ops (`table.init`/`elem.drop`/`table.copy`/`table.grow`/`table.size`/`table.fill`).
- **JS ABI boundary for `v128`:** `v128` is permitted in locals, internal function parameters/results, globals (including `v128.const` initializers), and stop frames. An **exported function** or **host import** whose signature contains `v128` is refused (`v128_boundary`).
- **`forbidFloats`:** refuses scalar float types (`f32`/`f64`) and scalar float ops, plus float SIMD instructions (`f32x4.*`, `f64x2.*`, `trunc_sat_f*`), while permitting integer and bitwise 128-bit SIMD.
- **Engine & compile limits:** `WASM_ENGINE_LIMITS`, `WASM_TABLE_ENTRIES` (`524,288`), and `WASM_COMPILE_BUDGET` (`16,777,216` locals × control constructs).

## 2. Fuel metering

Fuel is a signed 64-bit counter initialized to the invocation's budget.

- **Stretch boundaries:** Fuel is charged at the start of every straight-line stretch: function entry, every `loop` header, immediately after every `else`, and immediately after every non-final `end`.
- **Behind a `br_if` or an `if`:** these cut a stretch into pieces, since what follows them may not run. The first piece is charged with the stretch, and so is each further one as long as the further ones come to at most **16** units together (`WASM_STRETCH_OVERRUN`). The first that does not fit begins a stretch of its own, with the same rule. So a program pays for at most 16 units that it does not run, each time it leaves a stretch early. Code that no way leads to counts like any other.
- **Instruction weights:**
  - `nop`, `block`, `else` and `end` cost **nothing**: they mark places, and no engine does anything for them. (An interpreter's `br_table` lies in as many blocks as it has opcodes: at one unit for each, a
    turn of its loop would cost hundreds of times what it does.)
  - Every other non-SIMD instruction costs **1** fuel unit. A `loop` does, so whatever repeats is paid for.
  - Every fixed-width 128-bit SIMD instruction costs **1** fuel unit, except multi-instruction emulated ops:
    - **3 units:** `i8x16.popcnt` (`0x62`), `i64x2.mul` (`0xd5`)
    - **2 units:** `i8x16.swizzle` (`0x0e`), `i16x8.extmul_*` (`0x9c..=0x9f`), `i32x4.dot_i16x8_s` (`0xba`), `i32x4.extmul_*` (`0xbc..=0xbf`), `i64x2.extmul_*` (`0xdc..=0xdf`), `f32x4.sqrt/div/min/max` (`0xe3, 0xe7, 0xe8, 0xe9`), `f64x2.sqrt/div/min/max` (`0xef, 0xf3, 0xf4, 0xf5`).
  - **Bulk memory** (`memory.copy`, `memory.fill`, `memory.init`): in addition to the opcode's 1 unit, charges `floor(len / 64)` (`len >>> 6`) before executing the copy/fill.
- **Exhaustion:** When subtracting a stretch or bulk charge makes the fuel counter `< 0`, execution halts immediately with outcome `fuel_exhausted` and `fuel.used = limit`.

## 3. Weighted call depth

Every function entry adds `weight = 1 + floor((weightedParams + weightedLocals + 3) / 16)` to the call-depth counter (subtracted on return), where each scalar parameter/local (`i32`/`i64`/`f32`/`f64`) has weight **1** and each `v128` parameter/local has weight **4**.

Exceeding the limit halts execution with `stack_exhausted`. For a process (`wasi-proc-v3`) the limit is `PROCESS_MAX_CALL_DEPTH`, 65,536: 8 MiB of locals, the stack a program has on Linux. For a program that stops and resumes it is the configured `maxDepth`. Elsewhere it is `WASM_MAX_CALL_DEPTH`, 1,024, which every engine's own stack holds. A function whose weight is above 1,024 exceeds every limit.

An engine keeps deep calls off its own stack, or refuses the run as a fault of the device. Its own stack's end is never an outcome.

## 4. NaN canonicalization

- **Scalar floats:** `f32` ops `0x8d..=0x97, 0xb6` replace any NaN result with canonical quiet NaN `0x7fc00000`. `f64` ops `0x9b..=0xa5, 0xbb` replace any NaN result with `0x7ff8000000000000`.
- **Vector floats:**
  - `f32x4`: `demote_f64x2_zero` (`0x5e`), `ceil/floor/trunc/nearest` (`0x67..=0x6a`), `sqrt/add/sub/mul/div/min/max` (`0xe3..=0xe9`) replace each NaN lane with `0x7fc00000`.
  - `f64x2`: `promote_low_f32x4` (`0x5f`), `ceil/floor/trunc/nearest` (`0x74, 0x75, 0x7a, 0x94`), `sqrt/add/sub/mul/div/min/max` (`0xef..=0xf5`) replace each NaN lane with `0x7ff8000000000000`.
- **Bit-preserving ops:** loads, stores, constants, shuffles, swizzle, splats, extract/replace lane, bitwise ops, `abs`, `neg`, `copysign`, `pmin`, `pmax` preserve input NaN payloads bit-for-bit.
- An engine may elide canonicalization when static dataflow proves no bit-observing consumer can distinguish the NaN payload (including through a value of a local that only arithmetic can have written: `walkBody` tells apart the values that one local holds in turn), provided observable output, memory, globals, and frames are bit-identical to canonicalizing after every NaN-producing op.

## 5. `memory.grow`

The memory's declared maximum is clamped to `floor(maxMemoryBytes / 65536)`. Growing past the clamped maximum returns `-1` deterministically. If the host engine returns `-1` when `currentPages + delta <= maxPages`, that is a host allocation fault (`HostFaultError`), never a recorded outcome.

## 6. Outcomes and `fuel.used`

- `exit` (`exitCode`): `fuel.used` is total fuel consumed by the run.
- `fuel_exhausted`: `fuel.used = limit`.
- `stack_exhausted`: `fuel.used` is exact fuel consumed up to the overflowing call.
- `trapped`: `fuel.used` is exact fuel consumed up to the trapping stretch.
- `module_rejected`: `fuel.used = 0`.

## 7. Conformance corpus

`proofs/system/fixtures/rules-corpus.json` encodes self-contained modules with expected admission/rejection, results, memory digests, NaN bit patterns, outcomes, and exact fuel. Every engine (TypeScript `instrumentWasmModule` and its form for one-shot runs, `tightenWasmModule`, TypeScript `compilePausing` in all modes, and Rust `proofs/wasi` reference engine) executes and validates the entire corpus.
