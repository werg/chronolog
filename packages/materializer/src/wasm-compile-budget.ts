/**
 * The compile budget: a module the host would compile only by spending memory without bound is
 * refused before the engine sees it.
 *
 * An engine's baseline compiler (V8's Liftoff, as well as its optimizing tier) keeps the state of
 * every local at every open or merged control construct, and frees none of it until the function
 * is compiled. Its memory grows with locals × control constructs of one function: about 17 to 25
 * bytes for each pair. A continuation program built without local coalescing had a CPython eval
 * loop of 39,246 locals × 18,509 blocks; compiling it took 12 to 15 GB of host memory, and then
 * the engine's stack ran out. Fuel and the memory limit come too late, since nothing of the
 * program has run yet.
 *
 * So no function may have more than WASM_COMPILE_BUDGET pairs (2^24, a few hundred MB to compile).
 * Programs built as Chronolog builds them stay far below it: the largest function measured, a
 * coalesced bison, has 2.7 million; LLVM's has 0.3 million.
 *
 * The count is a pure function of the module's bytes. Every engine and every replica (Node, a
 * browser, a native jet, which runs the module this admission produced) refuses the same module
 * with the same code, `wasi:module_too_complex`. A replica that trusts an attested result runs
 * nothing, so it compiles nothing either.
 */
import { assertWasmEngineLimits } from './wasm-engine-limits.js'
import { WasmModuleRejectedError, WasmReader } from './wasm-reader.js'
import { simdOpInfo } from './wasm-rules.js'

/** The most locals × control constructs (block, loop, if, try, try_table) one function may have. */
export const WASM_COMPILE_BUDGET = 1 << 24

/** The rejection code of a run whose program is over the compile budget. */
export const WASM_TOO_COMPLEX_REJECTION = 'wasi:module_too_complex' as const

/** A function over the compile budget: its index (imports included) and its counts. */
export interface WasmCompileCost {
  readonly functionIndex: number
  readonly locals: number
  readonly blocks: number
}

/**
 * A module refused for its compile cost. `rejection` is the recorded refusal: the code, then the
 * function and its counts (`wasi:module_too_complex:function_3014:locals_39246:blocks_18509`),
 * all read from the bytes, so the same on every replica.
 */
export class WasmCompileBudgetError extends WasmModuleRejectedError {
  readonly cost: WasmCompileCost
  readonly rejection: string
  constructor(cost: WasmCompileCost) {
    super('compile_cost')
    this.name = 'WasmCompileBudgetError'
    this.cost = cost
    this.rejection = `${WASM_TOO_COMPLEX_REJECTION}:function_${cost.functionIndex}:locals_${cost.locals}:blocks_${cost.blocks}`
    this.message = `WASM_MODULE_REJECTED:compile_cost: function ${cost.functionIndex} has ${cost.locals} locals and ${cost.blocks} blocks, ` +
      `${cost.locals * cost.blocks} pairs over the budget of ${WASM_COMPILE_BUDGET}`
  }
}

/** Whether a recorded refusal is of the module itself (it never ran, so it used no fuel). */
export function isModuleRejection(rejected: unknown): boolean {
  return rejected === 'wasi:module_rejected' || (typeof rejected === 'string' && rejected.startsWith(`${WASM_TOO_COMPLEX_REJECTION}:`))
}

/** The recorded refusal for a module error: its own code for one over the compile budget. */
export function moduleRejection(err: WasmModuleRejectedError): string {
  return err instanceof WasmCompileBudgetError ? err.rejection : 'wasi:module_rejected'
}

/** A heap type or block type: one byte for a short form (0x40..0x7f), else a type index. */
const skipShort = (r: WasmReader): void => {
  const b = r.peek()
  if (b !== undefined && b >= 0x40 && b < 0x80) r.pos++
  else r.skipSleb(5)
}

export const skipValType = (r: WasmReader): void => {
  const b = r.byte()
  if (b === 0x63 || b === 0x64) skipShort(r)
}

const skipBlockType = (r: WasmReader): void => {
  const b = r.peek()
  if (b === 0x63 || b === 0x64) { r.pos++; skipShort(r) }
  else skipShort(r)
}

/** Limits: flags, then a minimum and an optional maximum (64-bit for a memory64). */
const skipLimits = (r: WasmReader): void => {
  const flags = r.byte()
  r.skipSleb(10)
  if ((flags & 1) !== 0) r.skipSleb(10)
}

const skipMemArg = (r: WasmReader): void => {
  if ((r.u32() & 0x40) !== 0) r.u32()
  r.u32()
}

/** Count the control constructs of one function body (after its locals); refuse what it cannot read. */
function countBlocks(r: WasmReader, end: number): number {
  let blocks = 0
  while (r.pos < end) {
    const op = r.byte()
    if (op === 0x02 || op === 0x03 || op === 0x04 || op === 0x06) { blocks++; skipBlockType(r); continue }
    if (op === 0x1f) {
      blocks++
      skipBlockType(r)
      const n = r.u32()
      for (let i = 0; i < n; i++) {
        const kind = r.byte()
        if (kind === 0x00 || kind === 0x01) r.u32()
        else if (kind !== 0x02 && kind !== 0x03) throw new WasmModuleRejectedError('catch_kind')
        r.u32()
      }
      continue
    }
    if (op === 0x00 || op === 0x01 || op === 0x05 || op === 0x0a || op === 0x0b || op === 0x0f || op === 0x19 ||
      op === 0x1a || op === 0x1b || op === 0xd1 || (op >= 0x45 && op <= 0xc4)) continue
    if (op === 0x07 || op === 0x08 || op === 0x09 || op === 0x0c || op === 0x0d || op === 0x10 || op === 0x12 ||
      op === 0x18 || (op >= 0x20 && op <= 0x26) || op === 0xd2) { r.u32(); continue }
    if (op === 0x11 || op === 0x13) { r.u32(); r.u32(); continue }
    if (op === 0x0e) { const n = r.u32(); for (let i = 0; i <= n; i++) r.u32(); continue }
    if (op === 0x1c) { const n = r.u32(); for (let i = 0; i < n; i++) skipValType(r); continue }
    if (op >= 0x28 && op <= 0x3e) { skipMemArg(r); continue }
    if (op === 0x3f || op === 0x40) { r.u32(); continue }
    if (op === 0x41) { r.skipSleb(5); continue }
    if (op === 0x42) { r.skipSleb(10); continue }
    if (op === 0x43) { r.skip(4); continue }
    if (op === 0x44) { r.skip(8); continue }
    if (op === 0xd0) { skipShort(r); continue }
    if (op === 0xfc) {
      const sub = r.u32()
      if (sub <= 7) continue
      if (sub === 8 || sub === 10 || sub === 12 || sub === 14) { r.u32(); r.u32(); continue }
      if (sub === 9 || sub === 11 || sub === 13 || (sub >= 15 && sub <= 17)) { r.u32(); continue }
      throw new WasmModuleRejectedError(`compile_cost_0xfc_${sub}`)
    }
    if (op === 0xfd) {
      const sub = r.u32(), imm = simdOpInfo(sub)?.imm
      if (imm === undefined) throw new WasmModuleRejectedError(`compile_cost_0xfd_${sub}`)
      if (imm === 'v128' || imm === 'shuffle') r.skip(16)
      if (imm === 'memarg' || imm === 'memarg_lane') skipMemArg(r)
      if (imm === 'lane' || imm === 'memarg_lane') r.skip(1)
      continue
    }
    throw new WasmModuleRejectedError(`compile_cost_0x${op.toString(16)}`)
  }
  return blocks
}

/**
 * The first function (in index order) over the compile budget, or null. Reads the type, import,
 * function and code sections only; anything it cannot read is refused (`WasmModuleRejectedError`).
 */
export function wasmCompileCost(bytes: Uint8Array): WasmCompileCost | null {
  return scanFunctions(bytes, (_index, locals, size) => locals * Math.floor(size / 2) > WASM_COMPILE_BUDGET,
    cost => cost.locals * cost.blocks > WASM_COMPILE_BUDGET)
}

/** One function's locals (parameters included) and control constructs, by index (imports included), or null when it has no body. */
export function wasmFunctionCost(bytes: Uint8Array, functionIndex: number): WasmCompileCost | null {
  return scanFunctions(bytes, index => index === functionIndex, () => true)
}

/**
 * The first function that `read` asks to count (from its index, locals and body size) and `found`
 * accepts once counted, or null.
 */
function scanFunctions(bytes: Uint8Array, read: (index: number, locals: number, size: number) => boolean,
  found: (cost: WasmCompileCost) => boolean): WasmCompileCost | null {
  const r = new WasmReader(bytes)
  r.pos = 8
  const params: number[] = []
  const funcTypes: number[] = []
  let imported = 0
  while (!r.done) {
    const id = r.byte()
    const size = r.u32()
    const end = r.pos + size
    if (end > bytes.byteLength) throw new WasmModuleRejectedError('section_size')
    if (id === 1) {
      const n = r.u32()
      for (let i = 0; i < n; i++) {
        if (r.byte() !== 0x60) throw new WasmModuleRejectedError('non_func_type')
        const p = r.u32()
        for (let j = 0; j < p; j++) skipValType(r)
        const q = r.u32()
        for (let j = 0; j < q; j++) skipValType(r)
        params.push(p)
      }
    } else if (id === 2) {
      const n = r.u32()
      for (let i = 0; i < n; i++) {
        r.skip(r.u32())
        r.skip(r.u32())
        const kind = r.byte()
        if (kind === 0x00) { r.u32(); imported++ }
        else if (kind === 0x01) { skipValType(r); skipLimits(r) }
        else if (kind === 0x02) skipLimits(r)
        else if (kind === 0x03) { skipValType(r); r.byte() }
        else if (kind === 0x04) { r.byte(); r.u32() }
        else throw new WasmModuleRejectedError('import_kind')
      }
    } else if (id === 3) {
      const n = r.u32()
      for (let i = 0; i < n; i++) funcTypes.push(r.u32())
    } else if (id === 10) {
      const n = r.u32()
      for (let i = 0; i < n; i++) {
        const bodyEnd = r.u32() + r.pos
        let locals = params[funcTypes[i] ?? -1] ?? 0
        const groups = r.u32()
        for (let g = 0; g < groups; g++) { locals += r.u32(); skipValType(r) }
        // Most functions are small: only one whose size allows an overrun is read.
        if (read(imported + i, locals, bodyEnd - r.pos)) {
          const cost = { functionIndex: imported + i, locals, blocks: countBlocks(r, bodyEnd) }
          if (found(cost)) return cost
        }
        r.pos = bodyEnd
      }
    }
    r.pos = end
  }
  return null
}

/**
 * Refuse, before any engine compiles it, a module over the compile budget (`WasmCompileBudgetError`)
 * or over a limit every engine has (wasm-engine-limits.ts). `bytes` are the ones to be compiled, not
 * the source they were made from. The budget goes first: it keeps the refusal it has always recorded.
 */
export function assertWasmCompilable(bytes: Uint8Array): void {
  const cost = wasmCompileCost(bytes)
  if (cost !== null) throw new WasmCompileBudgetError(cost)
  assertWasmEngineLimits(bytes)
}
