/**
 * Host bridge to Chronolog's Rust Wasm preparation and scheduling passes (`proofs/system/passes-wasm`).
 *
 * Isolation & runtime guarantees:
 * - Cloudflare Workers (`workerd`) forbid runtime `WebAssembly.compile`: call `installWasmPasses(module)`
 *   with a statically imported `wasm-passes.wasm` `WebAssembly.Module`.
 * - Stateless compilation passes (`passInstance`) and live process schedules (`schedInstance`) run in
 *   SEPARATE `WebAssembly.Instance`s so a trap or OOM while preparing an untrusted Wasm module can never
 *   corrupt or wipe any live `ProcessSchedule`.
 * - If any call breaks off (a trap, a full stack), its instance is immediately discarded and
 *   (for schedules) its epoch is incremented so stale handles from that instance can never access
 *   a fresh instance's handle table. That is a fault of this device (`shippedFault`): these calls are made in the
 *   middle of a program's run too, which would be recorded as crashed for it.
 */
import { compileWasmSync, decodeUtf8, HostFaultError, instantiateShipped, unpack, utf8 } from '@chronolog/canonical'
import { shippedFault } from './shipped-exports.js'
import { WASM_PASSES_WASM } from './wasm-passes-wasm.js'

interface PassExports {
  readonly memory: WebAssembly.Memory
  input(size: number): number
  output(): number
  output_size(): number
  shared_tag(size: number): number
  has_exceptions(size: number): number
  lower_exceptions(size: number, linking: number): number
  has_threads(size: number): number
  lower_threads(size: number, side: number): number
  check_process_state(size: number): number
  meter_module(size: number, flags: number, linking: number, memoryMaxPages: number, maxCallDepth: number): number
  sched_new(limitMem: bigint, limitProcs: number): number
  sched_drop(handle: number): void
  sched_query(handle: number, op: number, a: number, b: number, c: number): bigint
  sched_exec(handle: number, op: number, a: number, b: number, c: number, d: bigint): number
  sched_buf(handle: number, op: number, size: number): number
  sched_restore(limitMem: bigint, limitProcs: number, size: number): number
  pausing_compile(size: number, flags: number, linking: number, pages: number, memoryMaxPages: number, maxDepth: number, stackBytes: bigint): number
  pausing_works(size: number, flags: number, linking: number, pages: number, memoryMaxPages: number, maxDepth: number, stackBytes: bigint): number
  pausing_emit_part(size: number, linking: number, forks: number, pages: number, checks: number, exactTrap: number): number
  pausing_open(size: number, pages: number, exactTrap: number, importMemory: number): number
  pausing_emit(key: bigint, size: number, hasParts: number): number
  pausing_frames_of(key: bigint, number: number): number
  pausing_resume_module(key: bigint, size: number): number
  pausing_active_data(key: bigint): number
  pausing_cache_count(): number
  pausing_part(size: number, first: number): number
  pausing_heights(size: number): void
}

let compiled: WebAssembly.Module | undefined
let passInstance: PassExports | undefined
/** Which instance `passInstance` is: each numbers what it keeps from the same start. */
let passEpoch = 0n
let schedInstance: PassExports | undefined
let schedEpoch = 1

/**
 * For runtimes that forbid runtime WebAssembly compilation (Cloudflare Workers / `workerd`):
 * install a statically imported `wasm-passes.wasm` `WebAssembly.Module` before preparing or scheduling Wasm.
 */
export function installWasmPasses(module: WebAssembly.Module): void {
  compiled = module
  passInstance = undefined
  if (schedInstance !== undefined) {
    schedInstance = undefined
    schedEpoch++
  }
}

function moduleOf(): WebAssembly.Module {
  return compiled ??= compileWasmSync(unpack(WASM_PASSES_WASM), 'wasm-passes')
}

function withPassInstance<T>(fn: (p: PassExports) => T): T {
  if (passInstance === undefined) {
    passInstance = instantiateShipped(moduleOf(), 'wasm-passes').exports as unknown as PassExports
    passEpoch++
  }
  const p = passInstance
  try {
    const made = fn(p)
    // Wasm memory does not shrink: an instance that a large program made large is let go of, and what it had is read again when asked for
    if (passInstance === p && p.memory.buffer.byteLength > PASS_MEMORY_KEPT) releaseRustPasses()
    return made
  } catch (err) {
    const fault = shippedFault('wasm-passes', err)
    if (fault === null) throw err
    passInstance = undefined
    throw fault
  }
}

const PASS_MEMORY_KEPT = 768 * 1024 * 1024

/** Lets go of the passes' instance and all it keeps. A program it had is read again when it is asked for. */
export function releaseRustPasses(): void {
  passInstance = undefined
}

/** A key of the current instance, as its caller holds it. */
const heldKey = (key: bigint): bigint => passEpoch << 64n | key
/** The key within the current instance, or null where another one made it. */
const keyHere = (held: bigint): bigint | null => held >> 64n === passEpoch ? BigInt.asUintN(64, held) : null

function getSchedInstance(): { readonly p: PassExports; readonly epoch: number } {
  const p = schedInstance ??= instantiateShipped(moduleOf(), 'wasm-passes').exports as unknown as PassExports
  return { p, epoch: schedEpoch }
}

function withSchedInstance<T>(epoch: number, fn: (p: PassExports) => T): T {
  if (epoch !== schedEpoch || schedInstance === undefined) {
    throw new HostFaultError('PROCESS_SCHEDULE_TRAPPED')
  }
  return guardSched(schedInstance, fn)
}

/** Every call of the schedules' instance: one that breaks off ends all of them. */
function guardSched<T>(p: PassExports, fn: (p: PassExports) => T): T {
  try {
    return fn(p)
  } catch (err) {
    const fault = shippedFault('process schedule', err)
    if (fault === null) throw err
    schedInstance = undefined
    schedEpoch++
    throw fault
  }
}

function writeInput(p: PassExports, bytes: Uint8Array): void {
  const ptr = p.input(bytes.byteLength) >>> 0
  if (ptr === 0 && bytes.byteLength > 0) throw new HostFaultError('WASM_PASSES_OOM')
  if (bytes.byteLength > 0) new Uint8Array(p.memory.buffer, ptr, bytes.byteLength).set(bytes)
}

/** The output where it lies in the passes' memory: for a reader that copies out what it keeps, before anything else is called there. */
function viewOutput(p: PassExports): Uint8Array {
  const size = p.output_size() >>> 0
  if (size === 0) return new Uint8Array(0)
  const ptr = p.output() >>> 0
  return new Uint8Array(p.memory.buffer, ptr, size)
}

function readOutput(p: PassExports): Uint8Array {
  return viewOutput(p).slice()
}

function readError(p: PassExports): string {
  const size = p.output_size() >>> 0
  if (size === 0) return 'rejected'
  const ptr = p.output() >>> 0
  return decodeUtf8(new Uint8Array(p.memory.buffer, ptr, size))
}

export function rustSharedTagCode(name: string): number {
  return withPassInstance(p => {
    const encoded = utf8(name)
    writeInput(p, encoded)
    return p.shared_tag(encoded.byteLength) >>> 0
  })
}

export function rustHasWasmExceptions(bytes: Uint8Array, onReject: (reason: string) => never): boolean {
  return withPassInstance(p => {
    writeInput(p, bytes)
    const rc = p.has_exceptions(bytes.byteLength)
    if (rc < 0) onReject(readError(p))
    return rc !== 0
  })
}

export function rustLowerWasmExceptions(
  bytes: Uint8Array,
  linking: 'static' | 'main' | 'side',
  onReject: (reason: string) => never,
): Uint8Array {
  return withPassInstance(p => {
    writeInput(p, bytes)
    const mode = linking === 'static' ? 0 : linking === 'main' ? 1 : 2
    const rc = p.lower_exceptions(bytes.byteLength, mode)
    if (rc < 0) onReject(readError(p))
    if (rc === 0) return bytes
    return readOutput(p)
  })
}

export function rustHasWasmThreads(bytes: Uint8Array, onReject: (reason: string) => never): boolean {
  return withPassInstance(p => {
    writeInput(p, bytes)
    const rc = p.has_threads(bytes.byteLength)
    if (rc < 0) onReject(readError(p))
    return rc !== 0
  })
}

export function rustLowerWasmThreads(
  bytes: Uint8Array,
  side: boolean,
  onReject: (reason: string) => never,
): Uint8Array {
  return withPassInstance(p => {
    writeInput(p, bytes)
    const rc = p.lower_threads(bytes.byteLength, side ? 1 : 0)
    if (rc < 0) onReject(readError(p))
    if (rc === 0) return bytes
    return readOutput(p)
  })
}

export function rustCheckProcessState(bytes: Uint8Array): Uint8Array {
  return withPassInstance(p => {
    writeInput(p, bytes)
    const rc = p.check_process_state(bytes.byteLength)
    if (rc < 0) throw new Error(`PROCESS_STATE_INVALID:${readError(p)}`)
    return readOutput(p)
  })
}

export interface RustMeterOptions {
  readonly validateOnly?: boolean
  readonly forbidFloats?: boolean
  readonly allowWasiImports?: boolean
  readonly allowProcImports?: boolean
  readonly memoryMaxBytes?: number
  readonly linking?: 'main' | 'side'
  readonly maxCallDepth?: number
  readonly fixedMemories?: boolean
  readonly interpreter?: { readonly instructions: bigint }
  readonly words?: { readonly module: string; readonly functions: ReadonlyMap<string, readonly [parameters: readonly number[], results: readonly number[]]> }
  readonly tight?: boolean
}

export function rustMeterWasmModule(
  bytes: Uint8Array,
  options: RustMeterOptions,
  onReject: (reason: string) => never,
): { readonly bytes: Uint8Array<ArrayBuffer>; readonly maxMemoryBytes: number } {
  return withPassInstance(p => {
    const hasExtras = options.interpreter !== undefined || options.words !== undefined
    let payloadLen = bytes.byteLength
    if (!hasExtras) {
      writeInput(p, bytes)
    } else {
      const extParts: Uint8Array[] = []
      const pushU32 = (v: number): void => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v >>> 0, true); extParts.push(b) }
      if (options.interpreter === undefined) extParts.push(Uint8Array.of(0))
      else {
        const b = new Uint8Array(9)
        b[0] = 1
        new DataView(b.buffer).setBigInt64(1, options.interpreter.instructions, true)
        extParts.push(b)
      }
      if (options.words === undefined) extParts.push(Uint8Array.of(0))
      else {
        extParts.push(Uint8Array.of(1))
        const mod = utf8(options.words.module)
        pushU32(mod.byteLength); extParts.push(mod)
        pushU32(options.words.functions.size)
        for (const [name, [params, results]] of options.words.functions) {
          const nb = utf8(name)
          pushU32(nb.byteLength); extParts.push(nb)
          pushU32(params.length); extParts.push(Uint8Array.from(params))
          pushU32(results.length); extParts.push(Uint8Array.from(results))
        }
      }
      const extraLen = extParts.reduce((s, a) => s + a.byteLength, 0)
      payloadLen = 4 + extraLen + bytes.byteLength
      const ptr = p.input(payloadLen) >>> 0
      if (ptr === 0) throw new HostFaultError('WASM_PASSES_OOM')
      const dst = new Uint8Array(p.memory.buffer, ptr, payloadLen)
      new DataView(p.memory.buffer, ptr, 4).setUint32(0, extraLen, true)
      let off = 4
      for (const part of extParts) { dst.set(part, off); off += part.byteLength }
      dst.set(bytes, off)
    }
    const flags = (options.validateOnly === true ? 1 : 0)
      | (options.forbidFloats === true ? 2 : 0)
      | (options.allowWasiImports === true ? 4 : 0)
      | (options.allowProcImports === true ? 8 : 0)
      | (options.memoryMaxBytes !== undefined ? 32 : 0)
      | (options.fixedMemories === true ? 64 : 0)
      | (hasExtras ? 128 : 0)
      | (options.tight === true ? 256 : 0)
    const linking = options.linking === 'main' ? 1 : options.linking === 'side' ? 2 : 0
    const maxPages = options.memoryMaxBytes === undefined ? 0 : Math.floor(options.memoryMaxBytes / 65_536)
    const maxCallDepth = options.maxCallDepth ?? 1024
    const rc = p.meter_module(payloadLen, flags, linking, maxPages, maxCallDepth)
    if (rc < 0) onReject(readError(p))
    const out = viewOutput(p)
    const maxMemoryBytes = Number(new DataView(out.buffer, out.byteOffset, 8).getBigUint64(0, true))
    const metered = out.slice(8)
    return { bytes: metered, maxMemoryBytes }
  })
}

const I64_MIN = -(1n << 63n)

export interface RustSchedHandle {
  readonly handle: number
  readonly epoch: number
}

export function rustSchedNew(limitMem: number, limitProcs: number): RustSchedHandle {
  const { p, epoch } = getSchedInstance()
  return guardSched(p, () => ({ handle: p.sched_new(BigInt(limitMem), limitProcs >>> 0) >>> 0, epoch }))
}

export function rustSchedDrop(ref: RustSchedHandle): void {
  if (schedInstance === undefined || ref.epoch !== schedEpoch) return
  try { guardSched(schedInstance, p => { p.sched_drop(ref.handle >>> 0) }) } catch { /* Nobody has this one any more, and the rest hear of it at their next call */ }
}

export function rustSchedQuery(ref: RustSchedHandle, op: number, a = 0, b = 0, c = 0): bigint {
  return withSchedInstance(ref.epoch, p => {
    const v = p.sched_query(ref.handle >>> 0, op >>> 0, a >>> 0, b >>> 0, c >>> 0)
    if (v === I64_MIN) throw new Error(readError(p))
    return v
  })
}

export function rustSchedExec(ref: RustSchedHandle, op: number, a = 0, b = 0, c = 0, d = 0n): number {
  return withSchedInstance(ref.epoch, p => {
    const rc = p.sched_exec(ref.handle >>> 0, op >>> 0, a >>> 0, b >>> 0, c >>> 0, d)
    if (rc === -1) throw new Error(readError(p))
    return rc
  })
}

export function rustSchedBuf(ref: RustSchedHandle, op: number, input?: Uint8Array): Uint8Array {
  return withSchedInstance(ref.epoch, p => {
    const len = input === undefined ? 0 : input.byteLength
    if (input !== undefined && len > 0) writeInput(p, input)
    const rc = p.sched_buf(ref.handle >>> 0, op >>> 0, len)
    if (rc < 0) throw new Error(readError(p))
    return readOutput(p)
  })
}

export function rustSchedRestore(limitMem: number, limitProcs: number, input: Uint8Array): RustSchedHandle {
  const { p, epoch } = getSchedInstance()
  return guardSched(p, () => {
    writeInput(p, input)
    const rc = p.sched_restore(BigInt(limitMem), limitProcs >>> 0, input.byteLength)
    if (rc < 0) throw new Error(readError(p))
    return { handle: rc >>> 0, epoch }
  })
}

// --- Pausing pass FFI ---

class BinReader {
  readonly view: DataView
  pos = 0
  constructor(readonly bytes: Uint8Array) {
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  }
  u8(): number { return this.bytes[this.pos++]! }
  u32(): number { const v = this.view.getUint32(this.pos, true); this.pos += 4; return v }
  i32(): number { const v = this.view.getInt32(this.pos, true); this.pos += 4; return v }
  u64(): bigint { const v = this.view.getBigUint64(this.pos, true); this.pos += 8; return v }
  f64(): number { const v = this.view.getFloat64(this.pos, true); this.pos += 8; return v }
  sliceBytes(): Uint8Array<ArrayBuffer> {
    const n = this.u32()
    const out = this.bytes.slice(this.pos, this.pos + n)
    this.pos += n
    return out
  }
  str(): string {
    const n = this.u32()
    const out = decodeUtf8(this.bytes.subarray(this.pos, this.pos + n))
    this.pos += n
    return out
  }
}

export interface RustPausingMeta {
  readonly key: bigint
  readonly functions: number
  readonly maxDepth: number
  readonly framePages: number
  readonly interrupt: number
  readonly memoryLimits: { readonly min: number; readonly max: number }
  readonly tableLimits: { readonly min: number; readonly max: number | null } | null
  readonly entries: Map<string, { readonly params: readonly number[]; readonly results: readonly number[] }>
  readonly exported: Map<string, { readonly slot: number } | { readonly constant: number }>
  readonly globals: readonly { readonly index: number; readonly type: number }[]
  readonly exportNumbers: Map<string, number>
}

export interface RustPausingPartData {
  readonly widest: number
  readonly widestOwn: number
  readonly heaviest: number
  readonly types: readonly { readonly params: readonly number[]; readonly results: readonly number[] }[]
  readonly functionTypes: Uint32Array
  readonly lengths: Uint32Array
  readonly code: Uint8Array
  readonly marks: Float64Array
}

export interface RustPausingOptions {
  readonly allowWasiImports?: boolean
  readonly allowProcImports?: boolean
  readonly memoryMaxBytes: number
  readonly pages?: 'checked' | 'proved'
  readonly maxDepth?: number
  readonly stackBytes?: number
  readonly linking?: 'main' | 'side'
  readonly forks?: boolean
  readonly exactTrap?: boolean
}

function encodePausingArgs(options: RustPausingOptions, hasParts: boolean) {
  const flags = (options.allowWasiImports === true ? 1 : 0)
    | (options.allowProcImports === true ? 2 : 0)
    | (options.forks === true ? 8 : 0)
    | (options.exactTrap === true ? 16 : 0)
    | (options.maxDepth !== undefined ? 32 : 0)
    | (options.stackBytes !== undefined ? 64 : 0)
    | (hasParts ? 128 : 0)
  const linking = options.linking === 'main' ? 1 : options.linking === 'side' ? 2 : 0
  const pages = options.pages === 'checked' ? 1 : options.pages === 'proved' ? 2 : 0
  const maxPages = Math.floor(options.memoryMaxBytes / 65_536)
  const maxDepth = options.maxDepth ?? 0
  const stackBytes = BigInt(options.stackBytes ?? 0)
  return { flags, linking, pages, maxPages, maxDepth, stackBytes }
}

function readPausingMeta(r: BinReader): RustPausingMeta {
  const key = heldKey(r.u64())
  const functions = r.u32()
  const maxDepth = r.u32()
  const framePages = r.u32()
  const interrupt = r.i32()
  const memoryLimits = { min: r.u32(), max: r.u32() }
  const tableLimits = r.u8() === 0 ? null : { min: r.u32(), max: r.u8() === 0 ? null : r.u32() }
  const entries = new Map<string, { readonly params: readonly number[]; readonly results: readonly number[] }>()
  for (let n = r.u32(); n > 0; n--) {
    const name = r.str()
    const params = Array.from(r.sliceBytes())
    const results = Array.from(r.sliceBytes())
    entries.set(name, { params, results })
  }
  const exported = new Map<string, { readonly slot: number } | { readonly constant: number }>()
  for (let n = r.u32(); n > 0; n--) {
    const name = r.str()
    const kind = r.u8()
    exported.set(name, kind === 0 ? { slot: r.u32() } : { constant: r.i32() })
  }
  const globals: { readonly index: number; readonly type: number }[] = []
  for (let n = r.u32(); n > 0; n--) globals.push({ index: r.u32(), type: r.u8() })
  const exportNumbers = new Map<string, number>()
  for (let n = r.u32(); n > 0; n--) {
    const name = r.str()
    const num = r.i32()
    if (!exportNumbers.has(name)) exportNumbers.set(name, num)
  }
  return { key, functions, maxDepth, framePages, interrupt, memoryLimits, tableLimits, entries, exported, globals, exportNumbers }
}

function encodePartsBytes(parts: readonly RustPausingPartData[]): Uint8Array {
  let total = 4
  for (const part of parts) {
    total += 8 + 8 + 4 + 4
    for (const t of part.types) total += 4 + t.params.length + 4 + t.results.length
    total += 4 + part.functionTypes.length * 4
    total += 4 + part.lengths.length * 4
    total += 4 + part.code.byteLength
    total += 4 + part.marks.length * 8
  }
  const buf = new Uint8Array(total)
  const dv = new DataView(buf.buffer)
  let o = 0
  const u32 = (v: number) => { dv.setUint32(o, v >>> 0, true); o += 4 }
  const f64 = (v: number) => { dv.setFloat64(o, v, true); o += 8 }
  const raw = (b: Uint8Array) => { u32(b.byteLength); buf.set(b, o); o += b.byteLength }
  u32(parts.length)
  for (const part of parts) {
    f64(part.widest); f64(part.widestOwn); u32(part.heaviest)
    u32(part.types.length)
    for (const t of part.types) {
      raw(Uint8Array.from(t.params))
      raw(Uint8Array.from(t.results))
    }
    u32(part.functionTypes.length)
    for (let i = 0; i < part.functionTypes.length; i++) u32(part.functionTypes[i]!)
    u32(part.lengths.length)
    for (let i = 0; i < part.lengths.length; i++) u32(part.lengths[i]!)
    raw(part.code)
    u32(part.marks.length)
    for (let i = 0; i < part.marks.length; i++) f64(part.marks[i]!)
  }
  return buf
}

export function rustPausingCompile(
  bytes: Uint8Array,
  options: RustPausingOptions,
  parts: readonly RustPausingPartData[] | undefined,
  onReject: (reason: string) => never,
  /** What `rustPausingWorks` of the same bytes and options found, which checked them: they are not checked again. */
  heights?: Int32Array,
): { readonly meta: RustPausingMeta; readonly bytes: Uint8Array<ArrayBuffer>; readonly source: Uint8Array<ArrayBuffer> } {
  return withPassInstance(p => {
    const hasParts = parts !== undefined && parts.length > 0
    // One part at a time: all of them together are twice the size of the program
    for (let i = 0; hasParts && i < parts.length; i++) {
      const encoded = encodePartsBytes([parts[i]!])
      writeInput(p, encoded)
      if (p.pausing_part(encoded.byteLength, i === 0 ? 1 : 0) < 0) onReject(readError(p))
    }
    if (heights !== undefined) {
      writeInput(p, new Uint8Array(heights.buffer, heights.byteOffset, heights.byteLength))
      p.pausing_heights(heights.byteLength)
    }
    writeInput(p, bytes)
    const a = encodePausingArgs(options, hasParts)
    const rc = p.pausing_compile(bytes.byteLength, a.flags | (heights === undefined ? 0 : 256), a.linking, a.pages, a.maxPages, a.maxDepth, a.stackBytes)
    if (rc < 0) onReject(readError(p))
    const r = new BinReader(viewOutput(p))
    const meta = readPausingMeta(r)
    const outBytes = r.sliceBytes()
    const source = r.sliceBytes()
    return { meta, bytes: outBytes, source }
  })
}

export function rustPausingWorks(
  bytes: Uint8Array,
  options: RustPausingOptions,
  onReject: (reason: string) => never,
): { readonly heights: Int32Array; readonly outline: Uint8Array; readonly works: readonly { readonly from: number; readonly lengths: Uint32Array; readonly bodies: Uint8Array }[] } | null {
  return withPassInstance(p => {
    writeInput(p, bytes)
    const a = encodePausingArgs(options, false)
    const rc = p.pausing_works(bytes.byteLength, a.flags, a.linking, a.pages, a.maxPages, a.maxDepth, a.stackBytes)
    if (rc < 0) onReject(readError(p))
    if (rc === 0) return null
    const r = new BinReader(viewOutput(p))
    const nHeights = r.u32()
    const heights = new Int32Array(nHeights)
    for (let i = 0; i < nHeights; i++) heights[i] = r.u32()
    const outline = r.sliceBytes()
    const nWorks = r.u32()
    const works: { readonly from: number; readonly lengths: Uint32Array; readonly bodies: Uint8Array }[] = []
    for (let i = 0; i < nWorks; i++) {
      const from = r.u32()
      const nLen = r.u32()
      const lengths = new Uint32Array(nLen)
      for (let j = 0; j < nLen; j++) lengths[j] = r.u32()
      const bodies = r.sliceBytes()
      works.push({ from, lengths, bodies })
    }
    return { heights, outline, works }
  })
}

export function rustPausingEmitPart(
  outline: Uint8Array,
  linking: 'main' | 'side' | undefined,
  forks: boolean,
  pages: number,
  checks: 'checked' | 'proved' | undefined,
  exactTrap: boolean,
  heights: Int32Array,
  from: number,
  lengths: Uint32Array,
  bodies: Uint8Array,
  onReject: (reason: string) => never,
): RustPausingPartData {
  return withPassInstance(p => {
    const payloadLen = 4 + outline.byteLength + 4 + heights.length * 4 + 4 + 4 + lengths.length * 4 + 4 + bodies.byteLength
    const ptr = p.input(payloadLen) >>> 0
    if (ptr === 0) throw new HostFaultError('WASM_PASSES_OOM')
    const dv = new DataView(p.memory.buffer, ptr, payloadLen)
    const dst = new Uint8Array(p.memory.buffer, ptr, payloadLen)
    let o = 0
    const u32 = (v: number) => { dv.setUint32(o, v >>> 0, true); o += 4 }
    u32(outline.byteLength); dst.set(outline, o); o += outline.byteLength
    u32(heights.length); for (let i = 0; i < heights.length; i++) u32(heights[i]!)
    u32(from)
    u32(lengths.length); for (let i = 0; i < lengths.length; i++) u32(lengths[i]!)
    u32(bodies.byteLength); dst.set(bodies, o)
    const linkCode = linking === 'main' ? 1 : linking === 'side' ? 2 : 0
    const checkCode = checks === 'checked' ? 1 : checks === 'proved' ? 2 : 0
    const rc = p.pausing_emit_part(payloadLen, linkCode, forks ? 1 : 0, pages >>> 0, checkCode, exactTrap ? 1 : 0)
    if (rc < 0) onReject(readError(p))
    const r = new BinReader(viewOutput(p))
    const widest = r.f64()
    const widestOwn = r.f64()
    const heaviest = r.u32()
    const types: { readonly params: readonly number[]; readonly results: readonly number[] }[] = []
    for (let n = r.u32(); n > 0; n--) types.push({ params: Array.from(r.sliceBytes()), results: Array.from(r.sliceBytes()) })
    const nFt = r.u32()
    const functionTypes = new Uint32Array(nFt)
    for (let i = 0; i < nFt; i++) functionTypes[i] = r.u32()
    const nLen = r.u32()
    const outLengths = new Uint32Array(nLen)
    for (let i = 0; i < nLen; i++) outLengths[i] = r.u32()
    const code = r.sliceBytes()
    const nMarks = r.u32()
    const marks = new Float64Array(nMarks)
    for (let i = 0; i < nMarks; i++) marks[i] = r.f64()
    return { widest, widestOwn, heaviest, types, functionTypes, lengths: outLengths, code, marks }
  })
}

export function rustPausingOpen(
  source: Uint8Array,
  pages: 'checked' | 'proved' | undefined,
  exactTrap: boolean,
  importMemory: boolean,
  onReject: (reason: string) => never,
): RustPausingMeta {
  return withPassInstance(p => {
    writeInput(p, source)
    const pagesCode = pages === 'checked' ? 1 : pages === 'proved' ? 2 : 0
    const rc = p.pausing_open(source.byteLength, pagesCode, exactTrap ? 1 : 0, importMemory ? 1 : 0)
    if (rc < 0) onReject(readError(p))
    return readPausingMeta(new BinReader(viewOutput(p)))
  })
}

export function rustPausingEmit(
  key: bigint,
  parts: readonly RustPausingPartData[] | undefined,
  onReject: (reason: string) => never,
): Uint8Array<ArrayBuffer> | null {
  return withPassInstance(p => {
    const here = keyHere(key)
    if (here === null) return null
    const hasParts = parts !== undefined && parts.length > 0
    let len = 0
    if (hasParts) {
      const enc = encodePartsBytes(parts)
      writeInput(p, enc)
      len = enc.byteLength
    }
    const rc = p.pausing_emit(here, len, hasParts ? 1 : 0)
    if (rc === -2) return null
    if (rc < 0) onReject(readError(p))
    return readOutput(p) as Uint8Array<ArrayBuffer>
  })
}

export interface RustFrameValue { readonly local: number; readonly height: number; readonly type: number; readonly at: number }
export interface RustSiteFrame {
  readonly values: readonly RustFrameValue[]
  readonly size: number
  readonly callee: { readonly number: number; readonly type: string } | null
  readonly between: boolean
}
export interface RustFunctionFrames {
  readonly layout: { readonly values: readonly RustFrameValue[]; readonly size: number }
  readonly weight: number
  readonly results: readonly number[]
  readonly type: string
  readonly sites: Map<number, RustSiteFrame>
  readonly returning: boolean
}

function readFrameValues(r: BinReader): RustFrameValue[] {
  const n = r.u32()
  const vals: RustFrameValue[] = []
  for (let i = 0; i < n; i++) vals.push({ local: r.i32(), height: r.i32(), type: r.u8(), at: r.u32() })
  return vals
}

export function rustPausingFramesOf(key: bigint, number: number, onReject: (reason: string) => never): RustFunctionFrames | null {
  return withPassInstance(p => {
    const here = keyHere(key)
    if (here === null) return null
    const rc = p.pausing_frames_of(here, number >>> 0)
    if (rc === -2) return null
    if (rc < 0) onReject(readError(p))
    const r = new BinReader(viewOutput(p))
    const layoutSize = r.u32()
    const layoutValues = readFrameValues(r)
    const weight = r.u32()
    const returning = r.u8() !== 0
    const results = Array.from(r.sliceBytes())
    const type = r.str()
    const sites = new Map<number, RustSiteFrame>()
    for (let n = r.u32(); n > 0; n--) {
      const snum = r.u32()
      const size = r.u32()
      const between = r.u8() !== 0
      const callee = r.u8() === 0 ? null : { number: r.i32(), type: r.str() }
      const values = readFrameValues(r)
      sites.set(snum, { values, size, callee, between })
    }
    return { layout: { values: layoutValues, size: layoutSize }, weight, results, type, sites, returning }
  })
}

export function rustPausingResumeModule(
  key: bigint,
  wanted: readonly number[] | undefined,
  onReject: (reason: string) => never,
): { readonly bytes: Uint8Array<ArrayBuffer>; readonly callees: readonly number[]; readonly exported: readonly number[] } | null {
  return withPassInstance(p => {
    const here = keyHere(key)
    if (here === null) return null
    let len = 0
    if (wanted !== undefined) {
      const buf = new Uint8Array(4 + wanted.length * 4)
      const dv = new DataView(buf.buffer)
      dv.setUint32(0, wanted.length, true)
      for (let i = 0; i < wanted.length; i++) dv.setUint32(4 + i * 4, wanted[i]! >>> 0, true)
      writeInput(p, buf)
      len = buf.byteLength
    }
    const rc = p.pausing_resume_module(here, len)
    if (rc === -2) return null
    if (rc < 0) onReject(readError(p))
    const r = new BinReader(viewOutput(p))
    const bytes = r.sliceBytes()
    const callees: number[] = []
    for (let n = r.u32(); n > 0; n--) callees.push(r.u32())
    const exported: number[] = []
    for (let n = r.u32(); n > 0; n--) exported.push(r.u32())
    return { bytes, callees, exported }
  })
}

export function rustPausingActiveData(key: bigint, onReject: (reason: string) => never): readonly { readonly offset: number; readonly bytes: Uint8Array }[] | null {
  return withPassInstance(p => {
    const here = keyHere(key)
    if (here === null) return null
    const rc = p.pausing_active_data(here)
    if (rc === -2) return null
    if (rc < 0) onReject(readError(p))
    const r = new BinReader(viewOutput(p))
    const segs: { readonly offset: number; readonly bytes: Uint8Array }[] = []
    for (let n = r.u32(); n > 0; n--) segs.push({ offset: r.u32(), bytes: r.sliceBytes() })
    return segs
  })
}

export function rustPausingCacheStats(): { readonly count: number; readonly memoryBytes: number } {
  return withPassInstance(p => ({
    count: p.pausing_cache_count() >>> 0,
    memoryBytes: p.memory.buffer.byteLength,
  }))
}
