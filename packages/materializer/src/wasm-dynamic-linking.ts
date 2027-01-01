/**
 * Dynamic linking for WASI processes (docs/WASI_DYNAMIC_LINKING.md). A dynamic main imports
 * `env.dlopen`, `env.dlsym`, `env.dlclose`, `env.dlerror` and `env.dl_param_counts`; the host loads side modules in LLVM's
 * `dylink.0` ABI from the process's files and links them against the main's exports.
 *
 * Both hosts use the linker below. It keeps the loaded set as plain data (`DynamicLinkState`), so a
 * resumed, forked or replayed process re-instantiates the same modules at the same addresses.
 */
import { bytesToHex, CanonicalError, compileWasmSync, instantiateWasm, sha256Sync } from '@chronolog/canonical'
import { HostFaultError, programErrorText } from './sandbox-errors.js'
import { encodeU32, WasmModuleRejectedError, WasmReader } from './wasm-instrumentation.js'
import { segmentsFit, type SegmentHost } from './wasm-segments.js'

/** The functions a dynamic main imports from `env`, with their (params, results) arity in i32s. */
export const DYNAMIC_LINK_FUNCTIONS: Readonly<Record<string, readonly [number, number]>> = {
  dlopen: [2, 1], dlsym: [2, 1], dlclose: [1, 1], dlerror: [0, 1], dl_param_counts: [3, 1],
}
/** wasi-libc's `dlfcn.h`. */
export const RTLD_LAZY = 1
export const RTLD_NOW = 2
export const RTLD_NOLOAD = 4
export const RTLD_LOCAL = 8
export const RTLD_GLOBAL = 256
export const RTLD_NODELETE = 4096
const RTLD_KNOWN = RTLD_LAZY | RTLD_NOW | RTLD_NOLOAD | RTLD_LOCAL | RTLD_GLOBAL | RTLD_NODELETE
/** `dlopen(NULL)`: the main program. Side modules get handles from 2 up. */
const MAIN_HANDLE = 1

/** Names only the host and its instrumentation may bind: a side module may not import them. */
const RESERVED_IMPORT = /^__chronolog_/u
/** Process-wide names a compiled side module imports from the main: counters, exception. */
const SHARED_IMPORT = RESERVED_IMPORT
/** What provides a side module's dl calls: the host's loader, as for the main, one per process. Its name says so, and no record does. */
const HOST_PROVIDER = -2
const ofHost = ({ module, name, kind }: { readonly module: string; readonly name: string; readonly kind: string }): boolean =>
  module === 'env' && kind === 'function' && Object.hasOwn(DYNAMIC_LINK_FUNCTIONS, name)
const MAX_NEEDED = 64
const MAX_NAME_BYTES = 4096
const MAX_ALIGN_LOG2 = 16
/** Every table slot the host adds, across all modules of a process. */
export const MAX_DYNAMIC_TABLE_SLOTS = 1 << 20
/** The most side modules one process loads. */
export const MAX_LOADED_MODULES = 1024
/**
 * The libraries each cache of builds or compiled modules holds. A program loads its libraries one after
 * the other, so a cache smaller than its set never hits: SciPy alone has over a hundred.
 */
export const MAX_CACHED_LIBRARIES = 256
const ERROR_BUFFER_BYTES = 256

/** A refusal `dlopen` reports through `dlerror`: a deterministic result of the file view. */
export class DynamicLinkError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'DynamicLinkError'
  }
}

export interface Dylink {
  readonly memSize: number
  readonly memAlign: number
  readonly tableSize: number
  readonly tableAlign: number
  readonly needed: readonly string[]
}
/** An import the linker binds: a function, an `env` global or a GOT entry. Memory, table and bases are fixed. */
export interface SideImport {
  readonly module: 'env' | 'GOT.mem' | 'GOT.func'
  readonly name: string
  readonly kind: 'function' | 'global' | 'tag'
  /** A function import's type, as its type section encodes it (`0x60 params results`). */
  readonly type?: Uint8Array
}
export interface SideExport {
  readonly name: string
  readonly kind: 'function' | 'global' | 'other'
}
export interface SideModule {
  /** The module's bytes, and their SHA-256. */
  readonly bytes: Uint8Array
  readonly hash: string
  readonly dylink: Dylink
  /** Data at offsets from the module's memory base; the rest of `memSize` is zero. */
  readonly data: readonly { readonly offset: number; readonly bytes: Uint8Array }[]
  readonly imports: readonly SideImport[]
  readonly exports: readonly SideExport[]
  /**
   * The module without its start function, data segments and custom sections: ready to lower and
   * meter. When the linker relocates internal GOT entries (`__wasm_apply_global_relocs`, which the
   * start function calls), that function is exported under its own name for the host to call.
   */
  readonly prepared: Uint8Array
}

/** The function the host runs first after instantiating a side module: it sets the internal GOT. */
export const APPLY_GLOBAL_RELOCS = '__wasm_apply_global_relocs'

/**
 * Whether a side module was refused for what it holds, as it is on every device, so the `dlopen`
 * fails: its structure, a name in it that is not UTF-8, an instruction. Any other error while building
 * (a store not loaded yet, memory the host could not allocate, the compiler missing, an engine that
 * does not compile what was admitted) is the device's and must never be recorded as the outcome.
 */
export function isModuleRefusal(error: unknown): boolean {
  return error instanceof WasmModuleRejectedError || error instanceof CanonicalError ||
    (error instanceof Error && /^WASM_CONTINUATION_(?:UNSUPPORTED|LIMIT_INVALID|NO_CHECKPOINT_SITES|TRANSFORM_INVALID)\b/u.test(error.message))
}

/**
 * Whether a main program imports any of the host's dl calls (`dlopen`, `dlsym`, `dlclose`,
 * `dlerror`, `dl_param_counts`): such a program is linked dynamically. It may import any subset of them.
 */
export function isDynamicMain(bytes: Uint8Array): boolean {
  return importsFunction(bytes, (module, name) => module === 'env' && Object.hasOwn(DYNAMIC_LINK_FUNCTIONS, name))
}

/** Whether a program imports a function that `matches`. */
export function importsFunction(bytes: Uint8Array, matches: (module: string, name: string) => boolean): boolean {
  for (const s of sections(bytes, false)) {
    if (s.id !== 2) continue
    const r = new WasmReader(s.body)
    for (let n = r.u32(), i = 0; i < n; i++) {
      const module = r.name(), name = r.name(), kind = r.byte()
      if (kind === 0 && matches(module, name)) return true
      skipImportDesc(r, kind)
    }
  }
  return false
}

/** Of a file that is a module, the sections looked at for its exports, and the longest list of them. */
const EXPORTS_AMONG = 16, MAX_EXPORTS_BYTES = 1024 * 1024

/**
 * Whether a file is a linked program: a module that exports `_start` (an object file does not). Its
 * exports are among its first sections, so no more of it is read, whatever its size.
 */
export function isProgramModule(file: { readonly byteLength: number; readInto(offset: number, target: Uint8Array): number }): boolean {
  const head = new Uint8Array(8)
  if (file.readInto(0, head) < 8 || new DataView(head.buffer).getUint32(0) !== 0x0061736d) return false
  try {
    for (let at = 8, i = 0; at < file.byteLength && i < EXPORTS_AMONG; i++) {
      const r = new WasmReader(head.subarray(0, file.readInto(at, head)))
      const id = r.byte(), size = r.u32()
      at += r.pos
      if (id === 7) {
        if (size > MAX_EXPORTS_BYTES || at + size > file.byteLength) return false
        const body = new Uint8Array(size)
        file.readInto(at, body)
        return exportsStart(new WasmReader(body))
      }
      at += size
    }
  } catch (error) {
    if (!isModuleRefusal(error)) throw error // else a file still being written, say
  }
  return false
}

function exportsStart(r: WasmReader): boolean {
  for (let n = r.u32(); n > 0; n--) {
    const name = r.name(), kind = r.byte()
    r.u32()
    if (kind === 0 && name === '_start') return true
  }
  return false
}


/** `segmentsFit`; a segment whose place cannot be worked out fits nowhere. */
function fits(bytes: Uint8Array, host: SegmentHost): boolean {
  try { return segmentsFit(bytes, host) } catch (error) {
    if (error instanceof WasmModuleRejectedError) return false
    throw error
  }
}

interface Section { readonly id: number; readonly body: Uint8Array; readonly start: number; readonly end: number }

function sections(bytes: Uint8Array, strict: boolean): Section[] {
  if (bytes.length < 8 || bytes[0] !== 0 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d ||
      bytes[4] !== 1 || bytes[5] !== 0 || bytes[6] !== 0 || bytes[7] !== 0) {
    if (strict) throw new DynamicLinkError('not a WebAssembly module')
    return []
  }
  const out: Section[] = []
  const r = new WasmReader(bytes)
  r.pos = 8
  try {
    while (!r.done) {
      const start = r.pos
      const id = r.byte()
      const size = r.u32()
      const bodyStart = r.pos
      r.skip(size)
      out.push({ id, body: bytes.subarray(bodyStart, r.pos), start, end: r.pos })
    }
  } catch {
    if (strict) throw new DynamicLinkError('malformed module')
    return []
  }
  return out
}

/** Each function type of a type section, as encoded; none past a type that is not a plain function type. */
function functionTypes(body: Uint8Array | undefined): Uint8Array[] {
  const out: Uint8Array[] = []
  if (body === undefined) return out
  const r = new WasmReader(body)
  try {
    for (let n = r.u32(), i = 0; i < n; i++) {
      const at = r.pos
      if (r.byte() !== 0x60) return out
      for (let lists = 0; lists < 2; lists++) {
        for (let k = r.u32(); k > 0; k--) {
          const valtype = r.byte()
          // A reference type names its heap type.
          if (valtype === 0x63 || valtype === 0x64) r.u32()
        }
      }
      out.push(body.subarray(at, r.pos))
    }
  } catch {
    return out
  }
  return out
}

/** A function type, as its type section encodes it, as `wasm-pausing.ts` has it: the depth and the fuel are its last parameters, and the fuel its last result. */
function asCalled(type: Uint8Array): number[] {
  const r = new WasmReader(type)
  r.pos = 1
  const list = (added: readonly number[]): number[] => {
    const n = r.u32(), from = r.pos
    for (let k = n; k > 0; k--) { const valtype = r.byte(); if (valtype === 0x63 || valtype === 0x64) r.u32() }
    return [...encodeU32(n + added.length), ...type.subarray(from, r.pos), ...added]
  }
  return [0x60, ...list([0x7f, 0x7e]), ...list([0x7e])]
}

/**
 * The first function import a provider gives with another type than the module declares, found by
 * instantiating a module that imports only that function with the declared type: what the engine
 * refuses is the same on every device, so the error a guest sees is.
 */
function wrongTypeImport(imports: readonly SideImport[], env: Readonly<Record<string, unknown>>, deep: boolean): string | undefined {
  for (const imp of imports) {
    const value = env[imp.name]
    if (imp.module !== 'env' || imp.kind !== 'function' || imp.type === undefined || typeof value !== 'function') continue
    const typeSection = [...encodeU32(1), ...(deep && !Object.hasOwn(DYNAMIC_LINK_FUNCTIONS, imp.name) ? asCalled(imp.type) : imp.type)]
    const importSection = [1, 1, 0x65, 1, 0x66, 0, 0]
    const bytes = new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
      1, ...encodeU32(typeSection.length), ...typeSection, 2, ...encodeU32(importSection.length), ...importSection])
    let probe: WebAssembly.Module
    try { probe = compileWasmSync(bytes, 'dl-import-type') } catch { continue }
    try {
      instantiateWasm(probe, { e: { f: value } })
    } catch (error) {
      if (error instanceof WebAssembly.LinkError) return imp.name
      throw error
    }
  }
  return undefined
}

function skipImportDesc(r: WasmReader, kind: number): void {
  if (kind === 0) r.u32()
  else if (kind === 1) { r.byte(); const flags = r.byte(); r.u32(); if (flags & 1) r.u32() }
  else if (kind === 2) { const flags = r.byte(); r.u32(); if (flags & 1) r.u32() }
  else if (kind === 3) { r.byte(); r.byte() }
  else if (kind === 4) { r.byte(); r.u32() }
  else throw new DynamicLinkError(`unknown import kind ${kind}`)
}

function parseDylink(body: Uint8Array): Dylink {
  const r = new WasmReader(body)
  if (r.name() !== 'dylink.0') throw new DynamicLinkError('missing dylink.0 section')
  let memSize = 0, memAlign = 0, tableSize = 0, tableAlign = 0
  const needed: string[] = []
  while (!r.done) {
    const type = r.byte()
    const size = r.u32()
    const end = r.pos + size
    if (type === 1) {
      memSize = r.u32(); memAlign = r.u32(); tableSize = r.u32(); tableAlign = r.u32()
    } else if (type === 2) {
      const n = r.u32()
      if (n > MAX_NEEDED) throw new DynamicLinkError('too many needed libraries')
      for (let i = 0; i < n; i++) needed.push(r.name())
    }
    r.pos = end
  }
  if (r.pos !== body.length) throw new DynamicLinkError('malformed dylink.0 section')
  if (memAlign > MAX_ALIGN_LOG2 || tableAlign > MAX_ALIGN_LOG2) throw new DynamicLinkError('alignment over the limit')
  if (tableSize > MAX_DYNAMIC_TABLE_SLOTS) throw new DynamicLinkError('table over the limit')
  return { memSize, memAlign, tableSize, tableAlign, needed }
}

/** Read the offset of an active data segment: `global.get $__memory_base`, optionally plus a constant. */
function dataOffset(r: WasmReader, memoryBase: number): number {
  if (r.byte() !== 0x23 || r.u32() !== memoryBase) throw new DynamicLinkError('data segment not at the memory base')
  let offset = 0
  let op = r.byte()
  if (op === 0x41) {
    offset = r.s33()
    if (r.byte() !== 0x6a) throw new DynamicLinkError('data segment not at the memory base')
    op = r.byte()
  }
  if (op !== 0x0b || offset < 0) throw new DynamicLinkError('data segment not at the memory base')
  return offset
}

/**
 * What a side module's start function does, from wasm-ld's two synthetic functions: either one of
 * them, or `__wasm_start`, which calls `__wasm_apply_global_relocs` and then `__wasm_init_memory`.
 * The first sets internal GOT entries (`global.set g (global.get base + k)`, base being
 * `__memory_base` or `__table_base`); the host runs it. The second only zeroes the module's bss
 * (`memory.fill` at the memory base) and drops segments; the host does that itself. Returns the
 * index of the relocating function, or null. Anything else is refused.
 */
function startFunction(start: number, functionImports: number, bodies: readonly Uint8Array[], bases: ReadonlySet<number>,
  memoryBase: number, globalImports: number): number | null {
  const body = (index: number): WasmReader => {
    const code = bodies[index - functionImports]
    if (index < functionImports || code === undefined) throw new DynamicLinkError('unsupported start function')
    const r = new WasmReader(code)
    if (r.u32() !== 0) throw new DynamicLinkError('unsupported start function')
    return r
  }
  const relocates = (index: number): boolean => {
    const r = body(index)
    for (;;) {
      const op = r.byte()
      if (op === 0x0b) return r.done
      if (op !== 0x23 || !bases.has(r.u32())) return false
      if (r.byte() !== 0x41) return false
      r.skipSleb(5)
      if (r.byte() !== 0x6a || r.byte() !== 0x24 || r.u32() < globalImports) return false
    }
  }
  const zeroes = (index: number): boolean => {
    const r = body(index)
    for (;;) {
      const op = r.byte()
      if (op === 0x0b) return r.done
      if (op === 0x41) r.skipSleb(5)
      else if (op === 0x23) { if (r.u32() !== memoryBase) return false }
      else if (op === 0x6a) continue
      else if (op === 0xfc) {
        const sub = r.u32()
        if (sub === 0x0b) { if (r.byte() !== 0) return false }
        else if (sub === 0x09) r.u32()
        else return false
      } else return false
    }
  }
  if (relocates(start)) return start
  if (zeroes(start)) return null
  // __wasm_start: call __wasm_apply_global_relocs; call __wasm_init_memory.
  const r = body(start)
  const calls: number[] = []
  for (let op = r.byte(); op !== 0x0b; op = r.byte()) {
    if (op !== 0x10) throw new DynamicLinkError('unsupported start function')
    calls.push(r.u32())
  }
  if (!r.done || calls.length !== 2 || !relocates(calls[0]!) || !zeroes(calls[1]!)) throw new DynamicLinkError('unsupported start function')
  return calls[0]!
}

/** The export section with `name` added for function `index`. */
function withExport(body: Uint8Array | undefined, name: string, index: number): Uint8Array {
  const r = new WasmReader(body ?? Uint8Array.of(0))
  const count = r.u32()
  const encoded = new TextEncoder().encode(name)
  return Uint8Array.from([...encodeU32(count + 1), ...(body ?? Uint8Array.of(0)).subarray(r.pos),
    ...encodeU32(encoded.length), ...encoded, 0, ...encodeU32(index)])
}

function constExpr(r: WasmReader, globalImports: number): void {
  for (;;) {
    const op = r.byte()
    if (op === 0x0b) return
    if (op === 0x41 || op === 0x42) r.skipSleb(10)
    else if (op === 0x43) r.skip(4)
    else if (op === 0x44) r.skip(8)
    else if (op === 0x23) { if (r.u32() >= globalImports) throw new DynamicLinkError('initializer reads a defined global') }
    else if (op === 0xd2) r.u32()
    else if (op === 0xd0) r.byte()
    else if (op === 0xfd && r.u32() === 12) r.skip(16)
    else if (op !== 0x6a && op !== 0x6b && op !== 0x6c && op !== 0x7c && op !== 0x7d && op !== 0x7e) {
      throw new DynamicLinkError('unsupported initializer')
    }
  }
}

/**
 * Check a side module and split it into what the host does at load time (the `dylink.0` sizes, the
 * data to copy) and the code it instantiates. Throws `DynamicLinkError` with the reason.
 */
export function parseSideModule(bytes: Uint8Array): SideModule {
  const all = sections(bytes, true)
  const first = all[0]
  if (first === undefined || first.id !== 0) throw new DynamicLinkError('missing dylink.0 section')
  const dylink = parseDylink(first.body)
  const imports: SideImport[] = []
  const exports: SideExport[] = []
  const data: { offset: number; bytes: Uint8Array }[] = []
  let globalImports = 0
  let functionImports = 0
  let memoryBase = -1
  const bases = new Set<number>()
  let start: number | null = null
  const bodies: Uint8Array[] = []
  const types = functionTypes(all.find(s => s.id === 1)?.body)
  for (const s of all) {
    const r = new WasmReader(s.body)
    if (s.id === 2) {
      for (let n = r.u32(), i = 0; i < n; i++) {
        const module = r.name(), name = r.name(), kind = r.byte()
        if (RESERVED_IMPORT.test(name)) throw new DynamicLinkError(`reserved import ${module}.${name}`)
        if (kind === 0) {
          const type = types[r.u32()]
          functionImports++
          if (module !== 'env') throw new DynamicLinkError(`forbidden import ${module}.${name}`)
          imports.push({ module, name, kind: 'function', ...(type !== undefined ? { type } : {}) })
        } else if (kind === 1) {
          if (module !== 'env' || name !== '__indirect_function_table' || r.byte() !== 0x70) {
            throw new DynamicLinkError(`forbidden import ${module}.${name}`)
          }
          const flags = r.byte(); r.u32(); if (flags & 1) r.u32()
          if (flags > 1) throw new DynamicLinkError(`forbidden import ${module}.${name}`)
        } else if (kind === 2) {
          const flags = r.byte(); r.u32(); if (flags & 1) r.u32()
          if (module !== 'env' || name !== 'memory' || flags > 1) throw new DynamicLinkError(`forbidden import ${module}.${name}`)
        } else if (kind === 3) {
          const type = r.byte(), mutable = r.byte()
          const index = globalImports++
          if (module === 'env' && (name === '__memory_base' || name === '__table_base')) {
            if (type !== 0x7f || mutable !== 0) throw new DynamicLinkError(`forbidden import ${module}.${name}`)
            if (name === '__memory_base') memoryBase = index
            bases.add(index)
          } else if (module === 'GOT.mem' || module === 'GOT.func') {
            if (type !== 0x7f || mutable !== 1) throw new DynamicLinkError(`forbidden import ${module}.${name}`)
            imports.push({ module, name, kind: 'global' })
          } else if (module === 'env') {
            imports.push({ module, name, kind: 'global' })
          } else {
            throw new DynamicLinkError(`forbidden import ${module}.${name}`)
          }
        } else if (kind === 4) {
          r.byte(); r.u32()
          // A tag is the main's by name (see sharedTagCode); the lowering binds it.
          if (module !== 'env') throw new DynamicLinkError(`forbidden import ${module}.${name}`)
        } else {
          throw new DynamicLinkError(`forbidden import ${module}.${name}`)
        }
      }
    } else if (s.id === 4) {
      throw new DynamicLinkError('side module defines a table')
    } else if (s.id === 5) {
      throw new DynamicLinkError('side module defines a memory')
    } else if (s.id === 13) {
      throw new DynamicLinkError('side module defines an exception tag')
    } else if (s.id === 7) {
      for (let n = r.u32(), i = 0; i < n; i++) {
        const name = r.name(), kind = r.byte()
        r.u32()
        exports.push({ name, kind: kind === 0 ? 'function' : kind === 3 ? 'global' : 'other' })
      }
    } else if (s.id === 6) {
      // Initializers may read only imported globals: the host numbers the module's own globals anew.
      for (let n = r.u32(), i = 0; i < n; i++) {
        r.byte(); r.byte()
        constExpr(r, globalImports)
      }
    } else if (s.id === 9) {
      for (let n = r.u32(), i = 0; i < n; i++) {
        if (r.u32() !== 0) throw new DynamicLinkError('unsupported element segment')
        constExpr(r, globalImports)
        for (let k = r.u32(), j = 0; j < k; j++) r.u32()
      }
    } else if (s.id === 8) {
      start = r.u32()
    } else if (s.id === 10) {
      for (let n = r.u32(), i = 0; i < n; i++) {
        const size = r.u32()
        bodies.push(s.body.subarray(r.pos, r.pos + size))
        r.skip(size)
      }
    } else if (s.id === 11) {
      for (let n = r.u32(), i = 0; i < n; i++) {
        const flags = r.u32()
        if (flags === 1) throw new DynamicLinkError('passive data segment')
        if (flags === 2 && r.u32() !== 0) throw new DynamicLinkError('data segment for another memory')
        if (flags > 2) throw new DynamicLinkError('malformed data segment')
        const offset = dataOffset(r, memoryBase)
        const size = r.u32()
        const start = r.pos
        r.skip(size)
        if (offset + size > dylink.memSize) throw new DynamicLinkError('data segment beyond mem_size')
        data.push({ offset, bytes: s.body.subarray(start, r.pos) })
      }
    }
  }
  // Keep the sections the host instantiates; the host copies data and runs no start function. It
  // runs the internal GOT relocation the start function would have run, under its own name.
  const relocs = start === null ? null : startFunction(start, functionImports, bodies, bases, memoryBase, globalImports)
  const kept: Uint8Array[] = []
  for (const s of all) {
    if (s.id === 0 || s.id === 8 || s.id === 11 || s.id === 12) continue
    if (relocs !== null && s.id > 7 && !all.some(x => x.id === 7) && !kept.some(k => k[0] === 7)) {
      const body = withExport(undefined, APPLY_GLOBAL_RELOCS, relocs)
      kept.push(Uint8Array.from([7, ...encodeU32(body.length), ...body]))
    }
    if (s.id === 7 && relocs !== null) {
      if (exports.some(e => e.name === APPLY_GLOBAL_RELOCS)) throw new DynamicLinkError(`exports ${APPLY_GLOBAL_RELOCS}`)
      const body = withExport(s.body, APPLY_GLOBAL_RELOCS, relocs)
      kept.push(Uint8Array.from([7, ...encodeU32(body.length), ...body]))
    } else {
      kept.push(bytes.subarray(s.start, s.end))
    }
  }
  const prepared = new Uint8Array(8 + kept.reduce((n, s) => n + s.length, 0))
  prepared.set(bytes.subarray(0, 8))
  let at = 8
  for (const s of kept) { prepared.set(s, at); at += s.length }
  if (!WebAssembly.validate(prepared)) throw new DynamicLinkError('invalid module')
  return { bytes, hash: bytesToHex(sha256Sync(bytes)), dylink, data, imports, exports, prepared }
}

/** The side modules parsed of files whose bytes are still held: a host that reads a file again may give the same array. */
const parsedFiles = new WeakMap<Uint8Array, SideModule>()

function sideModuleOf(bytes: Uint8Array): SideModule {
  let side = parsedFiles.get(bytes)
  if (side === undefined) parsedFiles.set(bytes, side = parseSideModule(bytes))
  return side
}

/** One loaded side module, as the checkpoint records it. */
export interface LinkedModule {
  readonly path: string
  readonly hash: string
  /** Whether its exports serve later loads (`RTLD_GLOBAL`). */
  global: boolean
  refs: number
  readonly memoryBase: number
  readonly tableBase: number
  /** Indices of the modules in its `needed_dynlibs`, in order. */
  readonly needed: readonly number[]
  /**
   * How each import was bound, in import order, keyed `module.name`: the providing module (-1 for
   * the main) for a function or `env` global, the address for `GOT.mem`, the table slot for `GOT.func`.
   * The dl calls are always the host's and aren't here, as in the states of the proof guest.
   */
  readonly bindings: (readonly [string, number])[]
}
/** The loaded set of a process: plain data, restored by `DynamicLinker.restore`. */
export interface DynamicLinkState {
  readonly modules: LinkedModule[]
  /** Table slots the host appended: index, providing module (-1 for the main), export name. */
  readonly slots: (readonly [number, number, string])[]
  tableSize: number
  /** Address of the 256-byte `dlerror` buffer, 0 until first used. */
  errorBuffer: number
  /** The message `dlerror` returns next, if any. */
  error: string | null
}

export function emptyDynamicLinkState(): DynamicLinkState {
  return { modules: [], slots: [], tableSize: 0, errorBuffer: 0, error: null }
}

/** What a host gives the linker. */
export interface DynamicLinkHost {
  /**
   * The bytes of an absolute path in the process's file view, or null. The host records the read, and charges
   * for it first. Nobody changes the array: what was parsed of it holds when it is given again.
   */
  readonly readFile: (path: string) => Uint8Array | null
  /** Where a path begins that does not begin with `/`; null where that directory was removed. */
  readonly cwd: () => string | null
  /** The directories of `LD_LIBRARY_PATH`, in order. */
  readonly libraryPath: () => readonly string[]
  /** Charge a host call that handles `bytes` bytes. */
  readonly charge: (bytes: number) => void
  /** The runnable form of a side module: lowered, metered and, for a resident process, resumable. */
  readonly compile: (side: SideModule) => WebAssembly.Module
  /** The runnable form of a loaded module, by content hash, when a process resumes. */
  readonly compiled: (hash: string) => WebAssembly.Module
  /** The modules of a program that can be stopped (docs/OWN_PAUSING.md). */
  readonly stoppable?: {
    /** The export by which the others call a module's function `name`: with the depth as one more parameter, an `i32`. */
    readonly deep: (name: string) => string
    /** What the library that is instantiated next imports beside its own. */
    readonly imports: () => WebAssembly.Imports
    /** The library with the content hash `hash` is instantiated: none of it has run. */
    readonly loaded: (hash: string, instance: WebAssembly.Instance, imports: WebAssembly.Imports) => void
  }
  /** The loader that a library calls which loads others, if not this linker itself. */
  readonly loader?: WebAssembly.ModuleImports
  /** Run guest code from inside a host call: allocation, relocations, constructors. */
  readonly callGuest: <T>(call: () => T) => T
  /**
   * A lazily resumed process (docs/LAZY_MEMORY.md, B): make a range of memory resident before the
   * linker reads or writes it.
   */
  readonly touch?: (ptr: number, length: number) => void
}

type GuestFunction = (...args: number[]) => number

/**
 * A dynamic main's `env` imports, bound to its linker once the main is instantiated: the linker
 * needs the main's exports, and the main needs these imports to exist.
 */
export function deferredDynamicLinkImports(): { readonly env: Record<string, GuestFunction>; readonly bind: (linker: DynamicLinker) => void; readonly unbind: () => void } {
  let bound: Record<string, GuestFunction> | undefined
  const call = (name: string) => (...args: number[]): number => {
    if (bound === undefined) throw new Error('WASM_DYNAMIC_LINK_UNBOUND')
    return bound[name]!(...args)
  }
  return {
    env: Object.fromEntries(Object.keys(DYNAMIC_LINK_FUNCTIONS).map(name => [name, call(name)])),
    bind: linker => { bound = linker.imports() },
    unbind: () => { bound = undefined },
  }
}
const isFunction = (value: unknown): value is GuestFunction => typeof value === 'function'

/** Resolves and loads side modules for one process. */
export class DynamicLinker {
  readonly state: DynamicLinkState
  #serving: DynamicLinkHost | null
  readonly #main: Readonly<Record<string, unknown>>
  readonly #table: WebAssembly.Table
  readonly #memory: WebAssembly.Memory
  readonly #instances: WebAssembly.Instance[] = []
  /** Slots of functions already in the table: the host's, and the main's own, found on demand. */
  readonly #slotOf = new Map<string, number>()
  #mainSlots: Map<unknown, number> | null = null
  /** The main's own table, before the host added anything. */
  readonly #mainTableEnd: number

  constructor(host: DynamicLinkHost, main: { readonly exports: Readonly<Record<string, unknown>> }, state: DynamicLinkState = emptyDynamicLinkState()) {
    this.#serving = host
    this.#main = main.exports
    const table = this.#main.__indirect_function_table
    const memory = this.#main.memory
    if (!(table instanceof WebAssembly.Table)) throw new DynamicLinkError('the main does not export __indirect_function_table')
    if (!(memory instanceof WebAssembly.Memory)) throw new DynamicLinkError('the main does not export memory')
    this.#table = table
    this.#memory = memory
    this.state = state
    this.#mainTableEnd = table.length
    if (this.state.tableSize === 0) this.state.tableSize = table.length
  }

  get #host(): DynamicLinkHost {
    if (this.#serving === null) throw new Error('WASM_DYNAMIC_LINK_UNBOUND')
    return this.#serving
  }

  /** Who answers from here on: the next step, over the same instances, or nobody between two steps. */
  serve(host: DynamicLinkHost | null): void { this.#serving = host }

  /** Guest code run from a host call. An exception that escapes it is a trap, as at the entry. */
  #call(call: () => number): number {
    const result = this.#host.callGuest(call)
    const exception = this.#main.__chronolog_exn
    if (exception instanceof WebAssembly.Global && exception.value !== 0n) {
      throw new WebAssembly.RuntimeError('uncaught exception in code the host called')
    }
    return result
  }

  /** The side modules' instances, in load order. */
  get instances(): readonly WebAssembly.Instance[] { return this.#instances }

  /** The imports a dynamic main needs from `env`. */
  imports(): Record<string, GuestFunction> {
    return {
      dlopen: (path, flags) => this.#dlopen(path, flags),
      dlsym: (handle, name) => this.#dlsym(handle, name),
      dlclose: handle => this.#dlclose(handle),
      dlerror: () => this.#dlerror(),
      dl_param_counts: (from, count, out) => this.#paramCounts(from >>> 0, count >>> 0, out >>> 0),
    }
  }

  /**
   * Re-instantiate the recorded modules after the main, without copying data, relocating or running
   * constructors: the restored memory holds their effects. Rebuilds the table to its recorded size.
   */
  restore(): void {
    const { modules, slots, tableSize } = this.state
    if (tableSize < this.#table.length) throw new DynamicLinkError('table smaller than the main\'s')
    if (tableSize > this.#table.length) this.#table.grow(tableSize - this.#table.length)
    for (const record of modules) {
      const module = this.#host.compiled(record.hash)
      this.#instances.push(this.#instantiate(module, record, new Map(record.bindings)))
    }
    for (const [index, provider, name] of slots) {
      this.#table.set(index, this.#function(provider, name))
      this.#slotOf.set(`${provider}:${name}`, index)
    }
  }

  #fail(message: string): 0 {
    this.state.error = message
    return 0
  }

  #cString(ptr: number): string | null {
    const start = ptr >>> 0
    const touch = this.#host.touch
    if (touch !== undefined) {
      // Page by page up to the terminator, so a name never brings in the pages after it
      const limit = Math.min(start + MAX_NAME_BYTES + 1, this.#memory.buffer.byteLength)
      for (let at = start; at < limit;) {
        const next = Math.min(limit, (Math.floor(at / 4096) + 1) * 4096)
        touch(at, next - at)
        if (new Uint8Array(this.#memory.buffer, at, next - at).includes(0)) break
        at = next
      }
    }
    const bytes = new Uint8Array(this.#memory.buffer)
    const end = bytes.indexOf(0, start)
    if (end < 0 || end - start > MAX_NAME_BYTES) return null
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(start, end))
  }

  #find(path: string, from: string | null): { readonly path: string; readonly bytes: Uint8Array } | null {
    const cwd = path.startsWith('/') ? '' : this.#host.cwd()
    const candidates = path.includes('/')
      ? cwd === null ? [] : [path.startsWith('/') ? path : `${cwd}/${path}`]
      : [...(from === null ? [] : [from]), ...this.#host.libraryPath()].filter(dir => dir.startsWith('/')).map(dir => `${dir}/${path}`)
    for (const candidate of candidates) {
      const normal = normalPath(candidate)
      if (normal === null) continue
      const loaded = this.state.modules.findIndex(m => m.path === normal)
      if (loaded >= 0) return { path: normal, bytes: new Uint8Array(0) }
      const bytes = this.#host.readFile(normal)
      if (bytes !== null) return { path: normal, bytes }
    }
    return null
  }

  #dlopen(pathPtr: number, flags: number): number {
    if (pathPtr === 0) { this.#host.charge(0); return MAIN_HANDLE }
    const path = this.#cString(pathPtr)
    this.#host.charge(path?.length ?? 0)
    if (path === null) return this.#fail('file name too long')
    if ((flags & ~RTLD_KNOWN) !== 0 || ((flags & RTLD_GLOBAL) !== 0 && (flags & RTLD_LOCAL) !== 0)) {
      return this.#fail(`${path}: invalid mode ${flags}`)
    }
    const global = (flags & RTLD_GLOBAL) !== 0
    try {
      const found = this.#find(path, null)
      if (found !== null) {
        const index = this.state.modules.findIndex(m => m.path === found.path)
        if (index >= 0) {
          const record = this.state.modules[index]!
          record.refs++
          if (global) record.global = true
          return index + 2
        }
      }
      if ((flags & RTLD_NOLOAD) !== 0) return 0
      if (found === null) return this.#fail(`${path}: cannot open shared object file`)
      return this.#load(found, global) + 2
    } catch (error) {
      if (error instanceof DynamicLinkError) return this.#fail(error.message)
      throw error
    }
  }

  /** Load a module and the libraries it needs, depth first. Nothing changes until all of them resolve. */
  #load(root: { readonly path: string; readonly bytes: Uint8Array }, global: boolean): number {
    interface Planned { readonly path: string; readonly side: SideModule; readonly needed: number[]; module?: WebAssembly.Module }
    const plan: Planned[] = []
    const visiting = new Set<string>()
    const indexOf = (path: string): number => {
      const loaded = this.state.modules.findIndex(m => m.path === path)
      if (loaded >= 0) return loaded
      const planned = plan.findIndex(p => p.path === path)
      return planned >= 0 ? this.state.modules.length + planned : -1
    }
    const visit = (file: { readonly path: string; readonly bytes: Uint8Array }): number => {
      const known = indexOf(file.path)
      if (known >= 0) return known
      if (visiting.has(file.path)) throw new DynamicLinkError(`${file.path}: circular dependency`)
      visiting.add(file.path)
      let side: SideModule
      try {
        side = sideModuleOf(file.bytes)
      } catch (error) {
        if (error instanceof DynamicLinkError) throw new DynamicLinkError(`${file.path}: ${error.message}`)
        if (isModuleRefusal(error)) throw new DynamicLinkError(`${file.path}: malformed module`)
        throw error
      }
      const dir = file.path.slice(0, file.path.lastIndexOf('/')) || '/'
      const needed = side.dylink.needed.map(name => {
        const dep = this.#find(name, dir)
        if (dep === null) throw new DynamicLinkError(`${name}: cannot open shared object file (needed by ${file.path})`)
        return visit(dep)
      })
      plan.push({ path: file.path, side, needed })
      visiting.delete(file.path)
      return this.state.modules.length + plan.length - 1
    }
    const rootIndex = visit(root)
    const first = this.state.modules.length
    if (first + plan.length > MAX_LOADED_MODULES) throw new DynamicLinkError(`${root.path}: too many loaded libraries`)

    // Resolve every import of every planned module before anything changes.
    const planned = plan.map(p => new Set(p.side.exports.map(e => `${e.kind}:${e.name}`)))
    const offers = (index: number, name: string, want: 'function' | 'global'): boolean => {
      if (index >= first) return planned[index - first]!.has(`${want}:${name}`)
      const value = this.#instances[index]!.exports[name]
      return want === 'function' ? isFunction(value) : value instanceof WebAssembly.Global
    }
    const providers = (index: number): number[] => {
      const scope = [-1]
      this.state.modules.forEach((m, i) => { if (m.global) scope.push(i) })
      if (global) for (let i = first; i < first + plan.length; i++) scope.push(i)
      // Then the module itself and its needed libraries, breadth first.
      const queue = [index]
      for (let at = 0; at < queue.length; at++) {
        const i = queue[at]!
        if (!scope.includes(i)) scope.push(i)
        const needed = i < first ? this.state.modules[i]!.needed : plan[i - first]!.needed
        for (const n of needed) if (!queue.includes(n)) queue.push(n)
      }
      return scope
    }
    const resolved = plan.map((p, k) => {
      const index = first + k
      const scope = providers(index)
      return p.side.imports.map(imp => {
        // A side module that loads libraries itself calls the same loader as the main.
        if (ofHost(imp)) return HOST_PROVIDER
        const want = imp.module === 'GOT.func' || imp.kind === 'function' ? 'function' : 'global'
        const provider = scope.find(i => i === -1
          ? this.#mainExport(imp.name, want)
          : offers(i, imp.name, want))
        // A function import must come from a module already instantiated when this one is.
        if (provider === undefined || (imp.module === 'env' && provider >= index)) {
          throw new DynamicLinkError(`${p.path}: symbol not found: ${imp.name}`)
        }
        return provider
      })
    })

    for (const p of plan) {
      try {
        p.module = this.#host.compile(p.side)
      } catch (error) {
        if (error instanceof DynamicLinkError) throw new DynamicLinkError(`${p.path}: ${error.message}`)
        // Only the compiler refusing this module, as every device does, fails the dlopen. Anything
        // else is the device's failure (a store not loaded yet, a host fault, the engine's stack):
        // it interrupts the step, which runs again, and is never a refused dlopen.
        if (!isModuleRefusal(error)) throw error
        // The instrumentation's refusal, such as a forbidden instruction.
        throw new DynamicLinkError(`${p.path}: refused (${programErrorText(error)})`)
      }
    }

    // Memory from the main's allocator, table slots at the end of the table.
    const aligned = this.#main.aligned_alloc
    if (!isFunction(aligned)) throw new DynamicLinkError('the main does not export aligned_alloc')
    const bases = plan.map(p => {
      const { memSize, memAlign, tableSize, tableAlign } = p.side.dylink
      const memoryBase = memSize === 0 ? 0 : this.#call(() => aligned(2 ** memAlign, memSize)) >>> 0
      if (memSize !== 0 && memoryBase === 0) throw new DynamicLinkError(`${p.path}: out of memory`)
      const pad = (-this.state.tableSize >>> 0) % 2 ** tableAlign
      const tableBase = this.state.tableSize + pad
      if (tableBase + tableSize - this.#mainTableEnd > MAX_DYNAMIC_TABLE_SLOTS) throw new DynamicLinkError(`${p.path}: table over the limit`)
      this.#grow(tableBase + tableSize)
      this.#host.touch?.(memoryBase, memSize)
      const memory = new Uint8Array(this.#memory.buffer)
      memory.fill(0, memoryBase, memoryBase + memSize)
      for (const segment of p.side.data) memory.set(segment.bytes, memoryBase + segment.offset)
      return { memoryBase, tableBase }
    })

    // Instantiate in dependency order, then fill the GOT, then relocate and construct. Where that fails halfway, the libraries that are there stay
    // (`load` in proofs/system/core/src/dylink.rs, too). So a record says from the start what its library is bound to, as it is then: a process
    // that goes on elsewhere is made from the records.
    const gots: { readonly imp: SideImport; readonly provider: number; readonly global: WebAssembly.Global; readonly bound: (value: number) => void }[] = []
    plan.forEach((p, k) => {
      const index = first + k
      const bindings = new Map<string, number>()
      p.side.imports.forEach((imp, j) => bindings.set(`${imp.module}.${imp.name}`, resolved[k]![j]!))
      // The root counts one reference; a library loaded as a dependency counts none until opened.
      const bound = p.side.imports.map((imp, j) => ({ imp, provider: resolved[k]![j]! })).filter(({ provider }) => provider !== HOST_PROVIDER)
      const record: LinkedModule = {
        path: p.path, hash: p.side.hash, global, refs: index === rootIndex ? 1 : 0,
        memoryBase: bases[k]!.memoryBase, tableBase: bases[k]!.tableBase, needed: p.needed,
        bindings: bound.map(({ imp, provider }) => [`${imp.module}.${imp.name}`, imp.module === 'env' ? provider : 0] as const),
      }
      const got = new Map<string, WebAssembly.Global>()
      this.#instances.push(this.#instantiate(p.module!, record, bindings, got, p.side))
      this.state.modules.push(record)
      // A module may import one entry several times
      const places = new Map<string, number[]>()
      record.bindings.forEach(([key], j) => { places.set(key, [...places.get(key) ?? [], j]) })
      for (const [key, g] of got) {
        const at = places.get(key)!
        gots.push({ ...bound[at[0]!]!, global: g, bound: value => { for (const j of at) record.bindings[j] = [key, value] } })
      }
    })
    for (const { imp, provider, global: g, bound } of gots) {
      g.value = imp.module === 'GOT.mem' ? this.#address(provider, imp.name) : this.#slot(provider, imp.name)
      bound(g.value as number)
    }
    for (let k = 0; k < plan.length; k++) {
      const exports = this.#instances[first + k]!.exports as Record<string, unknown>
      for (const name of [APPLY_GLOBAL_RELOCS, '__wasm_apply_data_relocs', '__wasm_call_ctors']) {
        const fn = exports[name]
        if (isFunction(fn)) this.#call(() => fn())
      }
    }
    return rootIndex
  }

  #instantiate(module: WebAssembly.Module, record: LinkedModule, bindings: ReadonlyMap<string, number>,
    got?: Map<string, WebAssembly.Global>, side?: SideModule): WebAssembly.Instance {
    const env: Record<string, unknown> = {
      memory: this.#memory,
      __indirect_function_table: this.#table,
      __memory_base: new WebAssembly.Global({ value: 'i32', mutable: false }, record.memoryBase),
      __table_base: new WebAssembly.Global({ value: 'i32', mutable: false }, record.tableBase),
    }
    const gotMem: Record<string, WebAssembly.Global> = {}
    const gotFunc: Record<string, WebAssembly.Global> = {}
    for (const imp of WebAssembly.Module.imports(module)) {
      const key = `${imp.module}.${imp.name}`
      if (imp.module === 'env') {
        if (imp.name in env) continue
        if (SHARED_IMPORT.test(imp.name)) { env[imp.name] = this.#main[imp.name]; continue }
        if (ofHost(imp)) { env[imp.name] = (this.#host.loader ?? this.imports())[imp.name]; continue }
        const provider = bindings.get(key)
        // dlopen resolved every import before it changed anything; a restore replays those bindings.
        if (provider === undefined) throw new Error('WASM_DYNAMIC_LINK_BINDING')
        env[imp.name] = (provider === -1 ? this.#main : this.#instances[provider]!.exports)[imp.kind === 'function' ? this.#shared(imp.name) : imp.name]
      } else if (imp.module === 'GOT.mem' || imp.module === 'GOT.func') {
        const value = got === undefined ? bindings.get(key) ?? 0 : 0
        const g = new WebAssembly.Global({ value: 'i32', mutable: true }, value)
        got?.set(key, g)
        ;(imp.module === 'GOT.mem' ? gotMem : gotFunc)[imp.name] = g
      }
    }
    const imports: WebAssembly.Imports = { ...this.#host.stoppable?.imports(), env: env as WebAssembly.ModuleImports }
    if (Object.keys(gotMem).length > 0) imports['GOT.mem'] = gotMem
    if (Object.keys(gotFunc).length > 0) imports['GOT.func'] = gotFunc
    // Asked of the module, never of the engine: what traps below is this device's
    if (side !== undefined && !fits(side.prepared, {
      memoryBytes: this.#memory.buffer.byteLength, tableLength: this.#table.length,
      global: (from, name) => {
        const global = from === 'GOT.mem' ? gotMem[name] : from === 'GOT.func' ? gotFunc[name] : env[name]
        return global instanceof WebAssembly.Global && typeof global.value === 'number' ? global.value : undefined
      },
    })) throw new DynamicLinkError(`${record.path}: a segment is out of bounds`)
    try {
      const instance = instantiateWasm(module, imports)
      this.#host.stoppable?.loaded(record.hash, instance, imports)
      return instance
    } catch (error) {
      // Nothing of the library runs here: the host ran out of something
      if (error instanceof WebAssembly.RuntimeError || error instanceof RangeError) throw new HostFaultError('wasi: the engine could not instantiate a library', { cause: error })
      if (error instanceof WebAssembly.LinkError) {
        const name = side === undefined ? undefined : wrongTypeImport(side.imports, env, this.#host.stoppable !== undefined)
        throw new DynamicLinkError(`${record.path}: ${name === undefined ? 'an import has the wrong type' : `symbol of another type: ${name}`}`)
      }
      throw error
    }
  }

  #mainExport(name: string, kind: 'function' | 'global'): boolean {
    if (RESERVED_IMPORT.test(name)) return false
    const value = this.#main[name]
    return kind === 'function' ? isFunction(value) : value instanceof WebAssembly.Global
  }

  /** The export by which the modules call each other's function `name`. */
  #shared(name: string): string { return this.#host.stoppable?.deep(name) ?? name }

  /** A function as the table has it. */
  #function(provider: number, name: string): GuestFunction {
    const value = (provider === -1 ? this.#main : this.#instances[provider]?.exports)?.[this.#shared(name)]
    if (!isFunction(value) || (provider === -1 && RESERVED_IMPORT.test(name))) throw new DynamicLinkError(`symbol not found: ${name}`)
    return value
  }

  #address(provider: number, name: string): number {
    const value = provider === -1 ? this.#main[name] : this.#instances[provider]?.exports[name]
    if (!(value instanceof WebAssembly.Global) || typeof value.value !== 'number') throw new DynamicLinkError(`symbol not found: ${name}`)
    return ((provider === -1 ? 0 : this.state.modules[provider]!.memoryBase) + value.value) >>> 0
  }

  #grow(size: number): void {
    if (size > this.#table.length) this.#table.grow(size - this.#table.length)
    this.state.tableSize = Math.max(this.state.tableSize, size)
  }

  /** The table slot of a function: its existing one, or a new one at the end of the table. */
  #slot(provider: number, name: string): number {
    const key = `${provider}:${name}`
    const known = this.#slotOf.get(key)
    if (known !== undefined) return known
    const fn = this.#function(provider, name)
    if (provider === -1) {
      if (this.#mainSlots === null) {
        // The main's own function pointers: the same function must have the same address everywhere.
        this.#mainSlots = new Map()
        for (let i = 0; i < this.#mainTableEnd; i++) {
          const entry = this.#table.get(i) as unknown
          if (entry !== null && !this.#mainSlots.has(entry)) this.#mainSlots.set(entry, i)
        }
      }
      const own = this.#mainSlots.get(fn)
      if (own !== undefined) { this.#slotOf.set(key, own); return own }
    }
    const index = this.state.tableSize
    if (index + 1 - this.#mainTableEnd > MAX_DYNAMIC_TABLE_SLOTS) throw new DynamicLinkError('table over the limit')
    this.#grow(index + 1)
    this.#table.set(index, fn)
    this.state.slots.push([index, provider, name])
    this.#slotOf.set(key, index)
    return index
  }

  #dlsym(handle: number, namePtr: number): number {
    const name = this.#cString(namePtr)
    this.#host.charge(name?.length ?? 0)
    if (name === null) return this.#fail('symbol name too long')
    if (RESERVED_IMPORT.test(name)) return this.#fail(`symbol not found: ${name}`)
    let scope: number[]
    if (handle === 0 || handle === MAIN_HANDLE) {
      scope = [-1]
      this.state.modules.forEach((m, i) => { if (m.global) scope.push(i) })
    } else {
      const index = handle - 2
      if (index < 0 || index >= this.state.modules.length) return this.#fail(`invalid handle ${handle >>> 0}`)
      scope = [index]
      for (let at = 0; at < scope.length; at++) {
        for (const n of this.state.modules[scope[at]!]!.needed) if (!scope.includes(n)) scope.push(n)
      }
    }
    try {
      for (const provider of scope) {
        if (provider === -1 ? this.#mainExport(name, 'function') : isFunction(this.#instances[provider]!.exports[name])) {
          return this.#slot(provider, name)
        }
        if (provider === -1 ? this.#mainExport(name, 'global') : this.#instances[provider]!.exports[name] instanceof WebAssembly.Global) {
          return this.#address(provider, name)
        }
      }
    } catch (error) {
      if (error instanceof DynamicLinkError) return this.#fail(error.message)
      throw error
    }
    return this.#fail(`symbol not found: ${name}`)
  }

  #dlclose(handle: number): number {
    this.#host.charge(0)
    if (handle === MAIN_HANDLE) return 0
    const record = this.state.modules[handle - 2]
    if (record === undefined || record.refs === 0) {
      this.state.error = `invalid handle ${handle >>> 0}`
      return 1
    }
    // As in musl, nothing is unloaded: addresses and table slots stay valid.
    record.refs--
    return 0
  }

  #dlerror(): number {
    this.#host.charge(0)
    const message = this.state.error
    if (message === null) return 0
    this.state.error = null
    if (this.state.errorBuffer === 0) {
      const aligned = this.#main.aligned_alloc
      if (!isFunction(aligned)) return 0
      this.state.errorBuffer = this.#call(() => aligned(1, ERROR_BUFFER_BYTES)) >>> 0
      if (this.state.errorBuffer === 0) return 0
    }
    const encoded = new TextEncoder().encode(message).subarray(0, ERROR_BUFFER_BYTES - 1)
    this.#host.touch?.(this.state.errorBuffer, encoded.length + 1)
    const memory = new Uint8Array(this.#memory.buffer)
    memory.set(encoded, this.state.errorBuffer)
    memory[this.state.errorBuffer + encoded.length] = 0
    return this.state.errorBuffer
  }

  /**
   * How many parameters the libraries' functions take: a byte for each of the `count` addresses after `from`, and 255 for
   * one that is the main's own or nobody's. The answer is how many addresses there are after `from`; 0 where `out` has no room.
   *
   * C calls a function through a pointer of another type with an argument too many and gets away with it. Here the call traps, so
   * who calls what others wrote (CPython an extension's methods) has to know.
   */
  #paramCounts(from: number, count: number, out: number): number {
    const there = Math.max(0, this.#table.length - from), length = Math.min(count, there)
    this.#host.charge(length)
    if (out + length > this.#memory.buffer.byteLength) return 0
    this.#host.touch?.(out, length)
    // Those of a program that can be stopped take the depth and the fuel as well (`asCalled`)
    const own = this.#host.stoppable === undefined ? 0 : 2
    const counts = new Uint8Array(this.#memory.buffer, out, length)
    for (let i = 0; i < length; i++) {
      const at = from + i, fn = at < this.#mainTableEnd ? null : this.#table.get(at) as { readonly length: number } | null
      counts[i] = fn === null ? NO_COUNT : Math.min(fn.length - own, NO_COUNT)
    }
    return there
  }
}

/** What `dl_param_counts` says of an address without a library's function. */
const NO_COUNT = 255

function normalPath(path: string): string | null {
  const parts: string[] = []
  for (const part of path.split('/')) {
    if (part === '' || part === '.') continue
    if (part === '..') { if (parts.pop() === undefined) return null; continue }
    parts.push(part)
  }
  return `/${parts.join('/')}`
}

const WASI_MODULE = 'wasi_snapshot_preview1'
const ERRNO_NOSYS = 52

/**
 * The WASI imports of `module`, with every function the host does not implement answering ENOSYS.
 * A dynamic main links all of libc, so it imports WASI functions no program calls (`fd_renumber`).
 */
export function completeWasiImports(module: WebAssembly.Module, imports: WebAssembly.Imports): WebAssembly.Imports {
  const wasi = imports[WASI_MODULE]
  if (wasi === undefined) return imports
  const missing = WebAssembly.Module.imports(module).filter(i => i.module === WASI_MODULE && i.kind === 'function' && !(i.name in wasi))
  if (missing.length === 0) return imports
  return { ...imports, [WASI_MODULE]: { ...wasi, ...Object.fromEntries(missing.map(i => [i.name, () => ERRNO_NOSYS])) } }
}
