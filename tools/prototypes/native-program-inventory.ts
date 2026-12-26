/**
 * Structural audit of the pinned Binaryen 123 native continuation output.
 * No instance, start function, Binaryen loader or host import runs here.
 * The caller must authenticate the prepared bytes and execution policy
 * independently. An inventory cannot prove metering, ancestry or authority.
 */
interface Limits {
  readonly initial: number
  readonly maximum: number | null
  readonly shared: boolean
}

type AbiKind = 'function' | 'table' | 'memory' | 'global'

interface AbiItem {
  readonly name: string
  readonly kind: AbiKind
  readonly type?: string
}

export interface NativeContinuationInventory {
  readonly format: 'chronolog-native-program-inventory/v1'
  readonly memories: readonly (Limits & { readonly imported: boolean; readonly maximum: number })[]
  readonly tables: readonly Limits[]
  readonly dataSegments: readonly { readonly memory: number | null; readonly size: number }[]
  readonly elementSegments: readonly { readonly table: number; readonly length: number }[]
  readonly imports: readonly (AbiItem & { readonly module: string })[]
  readonly exports: readonly (AbiItem & { readonly index: number })[]
  readonly start: number | null
  readonly globals: readonly string[]
  readonly mutable: readonly { readonly internal: string; readonly exported: string; readonly saved: string }[]
  readonly controls: {
    readonly pollEnabled: string
    readonly growRefused: string
    readonly asyncifyState: string
    readonly asyncifyData: string
  }
}

const page = 65_536
const prefix = '__chronolog_native_'
const host = 'chronolog_native_continuation'
const decoder = new globalThis.TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
function fail(reason: string): never { throw new Error('NATIVE_INVENTORY_' + reason) }
const kinds: readonly AbiKind[] = ['function', 'table', 'memory', 'global']
const valueTypes: Readonly<Record<number, string>> = { 127: 'i32', 126: 'i64', 125: 'f32', 124: 'f64', 123: 'v128' }
const utf8 = (bytes: Uint8Array): string => {
  try { return decoder.decode(bytes) } catch { return fail('UTF8') }
}
const numeric = (reader: Reader): string => valueTypes[reader.byte()] ?? fail('VALUE_TYPE')
const controlSignatures: Readonly<Record<string, string>> = {
  asyncify_start_unwind: 'i32->',
  asyncify_start_rewind: 'i32->',
  asyncify_stop_unwind: '->',
  asyncify_stop_rewind: '->',
  asyncify_get_state: '->i32',
}

// Declared vector lengths are not allocation instructions. Bound each before
// growing JS tables, as well as the total work/bytes read across all sections.
class Reader {
  readonly bytes: Uint8Array
  pos: number
  readonly end: number

  constructor(bytes: Uint8Array, start = 0, end = bytes.length) {
    this.bytes = bytes
    this.pos = start
    this.end = end
  }

  byte(): number {
    if (this.pos >= this.end) fail('TRUNCATED')
    return this.bytes[this.pos++]!
  }

  u32(): number {
    let n = 0
    for (let i = 0; i < 5; i++) {
      const b = this.byte()
      if (i === 4 && b > 15) fail('INTEGER')
      n += (b & 127) * 2 ** (7 * i)
      if (b < 128) return n
    }
    return fail('INTEGER')
  }

  skip(length: number): number {
    const at = this.pos
    if (length > this.end - at) fail('TRUNCATED')
    this.pos += length
    return at
  }

  sub(): Reader {
    const size = this.u32()
    return new Reader(this.bytes, this.skip(size), this.pos)
  }

  count(max: number): number {
    const n = this.u32()
    if (n > max || n > this.end - this.pos) fail('VECTOR')
    return n
  }

  name(): string {
    const length = this.count(4096)
    return utf8(this.bytes.subarray(this.skip(length), this.pos))
  }

  signed(max: number): void {
    while (max-- > 0) if (this.byte() < 128) return
    fail('INTEGER')
  }

  limits(memory: true): Limits & { readonly maximum: number }
  limits(memory: false): Limits
  limits(memory: boolean): Limits {
    const flags = this.u32()
    if (memory ? flags !== 1 && flags !== 3 : flags > 1) fail('LIMITS')
    const initial = this.u32()
    const maximum = flags & 1 ? this.u32() : null
    if (initial > (memory ? 65_536 : 1_048_576)) fail('LIMITS')
    return { initial, maximum, shared: flags === 3 }
  }

  expression(): void {
    for (;;) {
      const op = this.byte()
      if (op === 0x0b) return
      if (op === 0x41) this.signed(5)
      else if (op === 0x42) this.signed(10)
      else if (op === 0x43) this.skip(4)
      else if (op === 0x44) this.skip(8)
      else if (op === 0x23) this.u32()
      else if (op === 0xfd && this.u32() === 12) this.skip(16)
      else if (![0x6a, 0x6b, 0x6c, 0x7c, 0x7d, 0x7e].includes(op)) fail('INITIALIZER')
    }
  }

  memarg(): void {
    if (this.u32() & 0x40) this.u32()
    this.u32()
  }
}

// Inspect even dormant functions: table mutation and post-start data.drop
// cannot be rebuilt by repeating the constructor and restoring memory/globals.
// The engine already validates instruction types, immediates and indices.
function checkCode(body: Reader, index: number, start: number | null, state: { callable: boolean; segmentUse: boolean }): void {
  for (let n = body.count(50_000); n > 0; n--) { body.u32(); numeric(body) }
  while (body.pos < body.end) {
    const op = body.byte()
    if (op >= 0x45 && op <= 0xc4) continue
    if (op === 0 || op === 1 || op === 5 || op === 11 || op === 15 || op === 26 || op === 27) continue
    if (op >= 2 && op <= 4) body.signed(5)
    else if (op === 0x0c || op === 0x0d || (op >= 0x20 && op <= 0x24)) body.u32()
    else if (op === 0x0e) {
      for (let n = body.count(1_048_576) + 1; n > 0; n--) body.u32()
    } else if (op === 0x10) {
      if (body.u32() === start) state.callable = true
    } else if (op === 0x11) { body.u32(); body.u32() }
    else if (op === 0x1c) { if (body.u32() !== 1) fail('SELECT'); numeric(body) }
    else if (op >= 0x28 && op <= 0x3e) body.memarg()
    else if (op === 0x3f || op === 0x40) {
      if (body.u32() !== 0) fail('STACK_RESIZE')
    } else if (op === 0x41) body.signed(5)
    else if (op === 0x42) body.signed(10)
    else if (op === 0x43) body.skip(4)
    else if (op === 0x44) body.skip(8)
    else if (op === 0xfc) {
      const sub = body.u32()
      if (sub <= 7) continue
      if (sub === 8 || sub === 9) {
        if (index !== start) fail('SEGMENT_LIFETIME')
        state.segmentUse = true
        body.u32()
        if (sub === 8 && body.u32() !== 0) fail('STACK_INIT')
      } else if (sub === 10) { body.u32(); body.u32() }
      else if (sub === 11) body.u32()
      else fail('TABLE_STATE')
    } else if (op === 0xfd) {
      const sub = body.u32()
      if (sub <= 11 || (sub >= 84 && sub <= 93)) {
        body.memarg()
        if (sub >= 84 && sub <= 91) body.byte()
      } else if (sub === 12 || sub === 13) body.skip(16)
      else if (sub >= 21 && sub <= 34) body.byte()
      else if (sub > 255) fail('SIMD')
    } else if (op === 0xfe) {
      const sub = body.u32()
      if (sub === 3) body.byte()
      else if (sub >= 16 && sub <= 78) body.memarg()
      else fail('ATOMIC')
    } else fail(op === 0x25 || op === 0x26 ? 'TABLE_STATE' : 'OPCODE')
  }
}

// Bind the saved controls to actual global indices from the pinned Asyncify
// accessor instructions; their export suffixes are not global indices.
function inspectControl(body: Reader, name: string): { readonly state: number; readonly data?: number } {
  if (body.u32() !== 0) fail('ASYNCIFY_CONTROL')
  if (name === 'asyncify_get_state') {
    if (body.byte() !== 0x23) fail('ASYNCIFY_CONTROL')
    const state = body.u32()
    if (body.byte() !== 0x0b || body.pos !== body.end) fail('ASYNCIFY_CONTROL')
    return { state }
  }
  const value = name === 'asyncify_start_unwind' ? 1 : name === 'asyncify_start_rewind' ? 2 : 0
  if (body.byte() !== 0x41 || body.byte() !== value || body.byte() !== 0x24) fail('ASYNCIFY_CONTROL')
  const state = body.u32()
  if (value === 0) return { state }
  if (body.byte() !== 0x20 || body.byte() !== 0 || body.byte() !== 0x24) fail('ASYNCIFY_CONTROL')
  return { state, data: body.u32() }
}

export function inspectNativeContinuationModule(bytes: Uint8Array): NativeContinuationInventory {
  if (!(bytes instanceof Uint8Array) || !(bytes.buffer instanceof ArrayBuffer) || bytes.length > 64 * 1024 * 1024) {
    fail('BYTE_LIMIT')
  }
  if (!globalThis.WebAssembly.validate(bytes as Uint8Array<ArrayBuffer>)) fail('MODULE')
  const reader = new Reader(bytes, 8)
  const types: string[] = []
  const functions: string[] = []
  const globals: { readonly imported?: string; readonly mutable: boolean }[] = []
  const imports: (AbiItem & { readonly module: string })[] = []
  const exports: (AbiItem & { readonly index: number })[] = []
  const memories: (Limits & { readonly imported: boolean; readonly maximum: number })[] = []
  const tables: Limits[] = []
  const dataSegments: { readonly memory: number | null; readonly size: number }[] = []
  const elementSegments: { readonly table: number; readonly length: number }[] = []
  const controlIndices = new Map<number, string>()
  const controlsFound = new Map<string, { readonly state: number; readonly data?: number }>()
  const exportsByName = new Map<string, AbiItem & { readonly index: number }>()
  const state = { callable: false, segmentUse: false }
  let importedFunctions = 0
  let start: number | null = null
  let sections = 0
  let slots = 0
  let abiBytes = 0
  const signature = (type: Reader): string => {
    const count = type.count(1024)
    if ((slots += count) > 262_144) fail('TYPE_LIMIT')
    return Array.from({ length: count }, () => numeric(type)).join(',')
  }
  while (reader.pos < reader.end) {
    const id = reader.byte(), s = reader.sub()
    if (++sections > 256) fail('SECTION_LIMIT')
    if (id === 0) continue
    if (id === 1) {
      for (let n = s.count(65_536); n > 0; n--) {
        if (s.byte() !== 0x60) fail('TYPE')
        types.push(signature(s) + '->' + signature(s))
      }
    } else if (id === 2) {
      for (let n = s.count(4096); n > 0; n--) {
        const module = s.name(), name = s.name(), kind = kinds[s.byte()]
        if (kind === 'function') {
          const type = types[s.u32()] ?? fail('TYPE')
          imports.push({ module, name, kind, type })
          functions.push(type)
          importedFunctions++
          abiBytes += type.length
        } else if (kind === 'memory') {
          memories.push({ ...s.limits(true), imported: true })
          imports.push({ module, name, kind })
        } else if (kind === 'global') {
          const type = numeric(s)
          if (module !== host || (name !== 'fuel' && name !== 'depth') || type !== (name === 'fuel' ? 'i64' : 'i32') || s.byte() !== 1) {
            fail('LEDGER')
          }
          imports.push({ module, name, kind, type })
          globals.push({ imported: name, mutable: true })
        } else fail('IMPORT')
        if ((abiBytes += module.length + name.length) > 1_048_576) fail('ABI_LIMIT')
      }
    } else if (id === 3) {
      for (let n = s.count(262_144); n > 0; n--) functions.push(types[s.u32()] ?? fail('TYPE'))
    } else if (id === 4) {
      for (let n = s.count(16); n > 0; n--) {
        if (s.byte() !== 0x70) fail('TABLE_TYPE')
        tables.push(s.limits(false))
      }
    } else if (id === 5) {
      for (let n = s.count(2); n > 0; n--) memories.push({ ...s.limits(true), imported: false })
    } else if (id === 6) {
      for (let n = s.count(4096); n > 0; n--) {
        const type = numeric(s), mutable = s.byte() === 1
        if (mutable && type !== 'i32') fail('MUTABLE_GLOBAL')
        globals.push({ mutable })
        s.expression()
      }
    } else if (id === 7) {
      for (let n = s.count(16_384); n > 0; n--) {
        const name = s.name(), kind = kinds[s.byte()], index = s.u32()
        if (!kind) fail('EXPORT')
        const fnType = kind === 'function' ? functions[index] : undefined
        const item: AbiItem & { readonly index: number } = fnType !== undefined ? { name, kind, index, type: fnType } : { name, kind, index }
        if ((abiBytes += name.length + (item.type?.length ?? 0)) > 1_048_576) fail('ABI_LIMIT')
        if (Object.hasOwn(controlSignatures, name)) {
          if (kind !== 'function' || index < importedFunctions || item.type !== controlSignatures[name] || controlIndices.has(index)) {
            fail('ASYNCIFY_EXPORT')
          }
          controlIndices.set(index, name)
        }
        exports.push(item)
        exportsByName.set(name, item)
      }
    } else if (id === 8) start = s.u32()
    else if (id === 9) {
      for (let n = s.count(65_536); n > 0; n--) {
        const flags = s.u32()
        if (flags !== 0 && flags !== 2) fail('ELEMENT_STATE')
        const table = flags === 2 ? s.u32() : 0
        s.expression()
        if (flags === 2 && s.byte() !== 0) fail('ELEMENT_TYPE')
        const length = s.count(1_048_576)
        for (let i = 0; i < length; i++) if (s.u32() === start) state.callable = true
        elementSegments.push({ table, length })
      }
    } else if (id === 10) {
      const count = s.count(262_144)
      for (let i = 0; i < count; i++) {
        const body = s.sub(), index = importedFunctions + i, name = controlIndices.get(index)
        if (name !== undefined) controlsFound.set(name, inspectControl(new Reader(bytes, body.pos, body.end), name))
        checkCode(body, index, start, state)
      }
    } else if (id === 11) {
      for (let n = s.count(65_536); n > 0; n--) {
        const flags = s.u32()
        if (flags > 2 || (flags === 2 && s.u32() !== 0)) fail('DATA_MEMORY')
        if (flags !== 1) s.expression()
        const size = s.u32()
        s.skip(size)
        dataSegments.push({ memory: flags === 1 ? null : 0, size })
      }
    } else if (id === 12) s.u32()
    else fail('SECTION')
    if (s.pos !== s.end) fail('SECTION_SIZE')
  }
  if (state.segmentUse && (state.callable || exports.some(item => item.kind === 'function' && item.index === start))) {
    fail('SEGMENT_LIFETIME')
  }
  const exported = (name: string, kind: AbiKind): number => {
    const item = exportsByName.get(name)
    if (item?.kind !== kind) fail('EXPORT')
    return item.index
  }
  const synthetic = imports.filter(item => item.module === host)
  if (
    synthetic.length !== 3
    || !synthetic.some(item => item.kind === 'function' && item.name === 'poll' && item.type === '->')
    || globals[exported('__chronolog_fuel', 'global')]?.imported !== 'fuel'
    || globals[exported('__chronolog_depth', 'global')]?.imported !== 'depth'
  ) {
    fail('LEDGER')
  }
  const mainMem = memories[0]
  const stack = memories[1]
  if (
    memories.length !== 2
    || !mainMem
    || !stack
    || exported(prefix + 'stack', 'memory') !== 1
    || stack.imported
    || stack.shared
    || stack.initial < 1
    || stack.initial > 256
    || stack.initial !== stack.maximum
    || (!mainMem.imported && !exports.some(e => e.kind === 'memory' && e.index === 0))
  ) {
    fail('MEMORY')
  }
  const saved = new Map<number, string>()
  const originals: { readonly internal: string; readonly exported: string; readonly index: number }[] = []
  const labels = new Set<string>()
  for (const item of exports) {
    if (!item.name.startsWith(prefix)) continue
    if (item.name === prefix + 'stack' || item.name === prefix + 'poll_enabled') continue
    const match = /^__chronolog_native_original_(0|[1-9][0-9]*)_((?:[0-9a-f]{2})+)$/u.exec(item.name)
    const g = globals[item.index]
    if (item.kind !== 'global' || !g?.mutable || g.imported) fail('GLOBAL_ALIAS')
    if (match) {
      const hexPairs = match[2]!.match(/../gu) ?? []
      const internal = utf8(Uint8Array.from(hexPairs, hex => Number.parseInt(hex, 16)))
      if (internal.includes('\0') || labels.has(internal)) fail('GLOBAL_ALIAS')
      labels.add(internal)
      originals.push({ internal, exported: item.name, index: item.index })
    } else if (/^__chronolog_native_saved_(?:0|[1-9][0-9]*)$/u.test(item.name) && !saved.has(item.index)) {
      saved.set(item.index, item.name)
    } else fail('GLOBAL_ALIAS')
  }
  const names: string[] = []
  globals.forEach((item, index) => {
    if (!item.mutable || item.imported) return
    const savedName = saved.get(index)
    if (savedName === undefined) fail('MISSING_GLOBAL')
    names.push(savedName)
  })
  const mutable = originals.map(({ internal, exported: exportedName, index }) => ({
    internal,
    exported: exportedName,
    saved: saved.get(index) ?? fail('GLOBAL_ROLES'),
  }))
  const stateGlobal = controlsFound.get('asyncify_get_state')?.state
  const dataGlobal = controlsFound.get('asyncify_start_unwind')?.data
  if (
    controlsFound.size !== 5
    || stateGlobal === undefined
    || dataGlobal === undefined
    || [...controlsFound.values()].some(control => control.state !== stateGlobal || (control.data !== undefined && control.data !== dataGlobal))
  ) {
    fail('ASYNCIFY_CONTROL')
  }
  const pollEnabled = saved.get(exported(prefix + 'poll_enabled', 'global'))
  const growRefused = saved.get(exported('__chronolog_grow_refused', 'global'))
  const asyncifyState = saved.get(stateGlobal)
  const asyncifyData = saved.get(dataGlobal)
  if (!pollEnabled || !growRefused || !asyncifyState || !asyncifyData) fail('GLOBAL_ROLES')
  const controls = { pollEnabled, growRefused, asyncifyState, asyncifyData }
  const roles = new Set<string>([...Object.values(controls), ...mutable.map(item => item.saved)])
  if (roles.size !== 4 + mutable.length || roles.size !== names.length) fail('GLOBAL_ROLES')
  return {
    format: 'chronolog-native-program-inventory/v1',
    memories,
    tables,
    dataSegments,
    elementSegments,
    imports,
    exports,
    start,
    globals: names,
    mutable,
    controls,
  }
}

function same(actual: unknown, expected: unknown): boolean {
  if (expected === null || typeof expected !== 'object') return actual === expected
  if (actual === null || typeof actual !== 'object' || Array.isArray(actual) !== Array.isArray(expected)) return false
  if (Array.isArray(expected) && (actual as unknown[]).length !== expected.length) return false
  const expectedRec = expected as Record<string, unknown>
  const actualRec = actual as Record<string, unknown>
  const keys = Object.keys(expectedRec)
  return Object.keys(actualRec).length === keys.length && keys.every(key => Object.hasOwn(actualRec, key) && same(actualRec[key], expectedRec[key]))
}

/** Compare decoded JSON metadata to independently inspected prepared bytes. */
export function validateNativeContinuationInventory(program: unknown, bytes: Uint8Array): NativeContinuationInventory {
  if (program === null || typeof program !== 'object') fail('MANIFEST')
  const p = program as Record<string, unknown>
  const inventory = inspectNativeContinuationModule(bytes)
  if (
    p.transform !== 'chronolog-native-continuation-experiment/v1'
    || p.size !== bytes.length
    || p.stackExport !== prefix + 'stack'
    || p.pollEnabledExport !== prefix + 'poll_enabled'
    || p.stackPages !== inventory.memories[1]?.initial
    || p.maxMemoryBytes !== (inventory.memories[0]?.maximum ?? -1) * page
    || !['fuel', 'depth', 'poll'].every(name => same(p[name + 'Import'], { module: host, name }))
    || !same(p.globals, inventory.globals)
    || !same(p.mutable, inventory.mutable.map(({ internal, exported }) => ({ internal, exported })))
    || (Object.hasOwn(p, 'inventory') && !same(p.inventory, inventory))
  ) {
    fail('MANIFEST')
  }
  return inventory
}
