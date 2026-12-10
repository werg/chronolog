/**
 * Complete state inventory for the source-pinned native continuation compiler.
 * This runs after native feature admission and Asyncify, never on a received
 * manifest. It describes every reconstruction obligation; it does not certify
 * that an arbitrary constructor normalizes passive data, or prove ancestry.
 */
import binaryen from 'binaryen'

export const NATIVE_CONTINUATION_INVENTORY = 'chronolog-native-continuation-inventory/v1' as const
export const NATIVE_CONTINUATION_MAX_SOURCE_BYTES = 64 * 1024 * 1024
type Import = { readonly module: string; readonly name: string } | null
type ValueType = 'i32' | 'i64' | 'f32' | 'f64' | 'v128'
interface NamedState {
  readonly import: Import
  readonly exports: readonly string[]
}
export interface NativeContinuationInventory {
  readonly format: typeof NATIVE_CONTINUATION_INVENTORY
  readonly memories: readonly (NamedState & {
    readonly role: 'guest' | 'control'
    readonly minimum: number
    readonly maximum: number
    readonly shared: boolean
  })[]
  readonly globals: readonly (NamedState & {
    readonly type: ValueType
    readonly mutable: boolean
    readonly role: 'fuel' | 'depth' | 'saved' | 'constant'
    readonly savedExport: string | null
  })[]
  readonly tables: readonly (NamedState & {
    readonly minimum: number
    readonly maximum: number | null
    readonly reconstruction: 'fixed-by-module'
  })[]
  readonly dataSegments: readonly {
    readonly bytes: number
    readonly passive: boolean
  }[]
  readonly elementSegments: readonly {
    readonly elements: number
    readonly reconstruction: 'fixed-by-module'
  }[]
  readonly functions: readonly {
    readonly name: string
    readonly params: readonly ValueType[]
    readonly results: readonly ValueType[]
  }[]
  readonly imports: readonly { readonly module: string; readonly name: string; readonly kind: WebAssembly.ImportExportKind }[]
  readonly asyncifyStateGlobal: string
  readonly pollEnabledGlobal: string
  readonly obligations: {
    readonly executor: 'single'
    readonly passiveData: 'none' | 'audited-constructor-normalization'
    readonly mutableTables: 'refused'
    readonly references: 'refused'
    readonly exceptions: 'refused'
    readonly hostFrames: 'adapter-inventory-required'
    readonly imageGenerations: 'adapter-inventory-required'
    readonly resources: 'adapter-inventory-required'
    readonly ancestry: 'independent-verification-required'
  }
}

const fail = (code: string): never => { throw new Error(`NATIVE_CONTINUATION_INVENTORY:${code}`) }
const bounded = (value: number, maximum: number, label: string): void => {
  if (!Number.isSafeInteger(value) || value < 0 || value > maximum) fail(label)
}
const valueType = (type: binaryen.Type): ValueType => {
  if (type === binaryen.i32) return 'i32'
  if (type === binaryen.i64) return 'i64'
  if (type === binaryen.f32) return 'f32'
  if (type === binaryen.f64) return 'f64'
  if (type === binaryen.v128) return 'v128'
  return fail('reference-value')
}

// Binaryen 123's public JS API has no memory enumeration, and its default
// getMemoryInfo() is ambiguous after a secondary memory is added. Read just
// the bounded import/memory sections of the already validated prepared bytes.
function storageInventory(bytes: Uint8Array): {
  memories: { import: Import; minimum: number; maximum: number; shared: boolean }[]
  dataSegments: { bytes: number; passive: boolean }[]
} {
  let at = 8, end = bytes.length
  const byte = (): number => at < end ? bytes[at++]! : fail('memory-section')
  const u32 = (): number => {
    let value = 0
    for (let shift = 0; shift < 35; shift += 7) {
      const next = byte(); value += (next & 127) * 2 ** shift
      if (next < 128) return value
    }
    return fail('memory-integer')
  }
  const name = (): string => {
    const length = u32(), begin = at; at += length
    if (at > end) return fail('memory-import')
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes.subarray(begin, at))
  }
  const memories: { import: Import; minimum: number; maximum: number; shared: boolean }[] = []
  const dataSegments: { bytes: number; passive: boolean }[] = []
  const constant = (): void => {
    for (;;) {
      const op = byte()
      if (op === 0x0b) return
      if (op === 0x41 || op === 0x42) {
        let last = byte(), count = 1
        while (last >= 128 && count++ < 10) last = byte()
        if (last >= 128) fail('data-offset')
      } else if (op === 0x23) u32()
      else if (![0x6a, 0x6b, 0x6c, 0x7c, 0x7d, 0x7e].includes(op)) fail('data-offset')
    }
  }
  const memory = (importedMemory: Import): void => {
    const flags = u32()
    if (flags !== 1 && flags !== 3) fail('memory-limits')
    const minimum = u32(), maximum = u32()
    bounded(maximum, 65_536, 'memory-maximum')
    if (minimum > maximum) fail('memory-minimum')
    memories.push({ import: importedMemory, minimum, maximum, shared: flags === 3 })
  }
  while (at < bytes.length) {
    end = bytes.length
    const section = byte(), size = u32()
    end = at + size
    if (end > bytes.length) fail('memory-section')
    if (section === 2) {
      const imports = u32(); bounded(imports, 65_536, 'imports')
      for (let index = 0; index < imports; index++) {
        const module = name(), importedName = name(), kind = byte()
        if (kind === 0) u32()
        else if (kind === 2) memory({ module, name: importedName })
        else if (kind === 3) {
          const type = byte()
          if (type !== 0x7f && type !== 0x7e) fail('ledger-type')
          if (byte() !== 1) fail('ledger-mutability')
        }
        else fail('unadmitted-import')
      }
    } else if (section === 5) {
      const defined = u32(); bounded(defined, 2, 'memory-count')
      for (let index = 0; index < defined; index++) memory(null)
    } else if (section === 11) {
      const count = u32(); bounded(count, 65_536, 'data-segments')
      for (let index = 0; index < count; index++) {
        const flags = u32()
        if (flags > 2 || (flags === 2 && u32() !== 0)) fail('data-memory')
        if (flags !== 1) constant()
        const length = u32(); at += length
        if (at > end) fail('data-length')
        dataSegments.push({ bytes: length, passive: flags === 1 })
      }
    } else at = end
    if (at !== end) fail('memory-section-length')
  }
  if (memories.length !== 2) fail('memory-count')
  return { memories, dataSegments }
}

export function inventoryPinnedNativeContinuation(
  module: binaryen.Module,
  bytes: Uint8Array<ArrayBuffer>,
  names: {
    readonly fuel: string
    readonly depth: string
    readonly saved: readonly string[]
    readonly stackExport: string
    readonly pollEnabledExport: string
  },
): NativeContinuationInventory {
  bounded(bytes.length, NATIVE_CONTINUATION_MAX_SOURCE_BYTES * 8, 'prepared-size')
  bounded(module.getNumGlobals(), 1024, 'globals')
  bounded(module.getNumTables(), 16, 'tables')
  bounded(module.getNumMemorySegments(), 65_536, 'data-segments')
  bounded(module.getNumElementSegments(), 65_536, 'element-segments')
  bounded(module.getNumExports(), 65_536, 'exports')
  const exports = Array.from({ length: module.getNumExports() }, (_, index) => binaryen.getExportInfo(module.getExportByIndex(index)))
  const aliases = (kind: binaryen.ExternalKinds, name: string): string[] => exports.filter(item => item.kind === kind && item.value === name).map(item => item.name)
  const imported = (info: { module: string | null; base: string | null }, present = info.module !== null && info.module !== ''): Import => !present ? null
    : { module: info.module ?? fail('import-module'), name: info.base ?? fail('import-name') }
  const functions = exports.filter(item => item.kind === binaryen.ExternalFunction).map(item => {
    const info = binaryen.getFunctionInfo(module.getFunction(item.value))
    return { name: item.name, params: binaryen.expandType(info.params).map(valueType), results: binaryen.expandType(info.results).map(valueType) }
  })
  const globals = Array.from({ length: module.getNumGlobals() }, (_, index) => {
    const info = binaryen.getGlobalInfo(module.getGlobalByIndex(index))
    const exported = aliases(binaryen.ExternalGlobal, info.name)
    const savedExport = names.saved.find(name => exported.includes(name)) ?? null
    const role = info.name === names.fuel ? 'fuel' as const : info.name === names.depth ? 'depth' as const
      : info.mutable ? 'saved' as const : 'constant' as const
    if (role === 'saved' && (info.type !== binaryen.i32 || savedExport === null || info.init === 0)) fail('unrecorded-global')
    if (role === 'constant' && info.init === 0) fail('external-constant')
    return { import: imported(info, info.init === 0), exports: exported, type: valueType(info.type), mutable: info.mutable, role, savedExport }
  })
  if (globals.filter(item => item.role === 'saved').length !== names.saved.length || new Set(names.saved).size !== names.saved.length) fail('saved-global-coverage')
  if (globals.filter(item => item.role === 'fuel').length !== 1 || globals.filter(item => item.role === 'depth').length !== 1) fail('shared-ledgers')
  const getter = exports.find(item => item.kind === binaryen.ExternalFunction && item.name === 'asyncify_get_state')
  if (getter === undefined) return fail('state-getter')
  const stateBody = binaryen.getExpressionInfo(binaryen.getFunctionInfo(module.getFunction(getter.value)).body)
  if (stateBody.id !== binaryen.GlobalGetId) return fail('state-getter-shape')
  const stateName = (stateBody as binaryen.GlobalGetInfo).name
  const stateGlobal = globals.find(item => item.exports.some(name => aliases(binaryen.ExternalGlobal, stateName).includes(name)))?.savedExport
  const pollGlobal = globals.find(item => item.exports.includes(names.pollEnabledExport))?.savedExport
  if (stateGlobal == null || pollGlobal == null) return fail('control-global-coverage')
  const stack = exports.find(item => item.kind === binaryen.ExternalMemory && item.name === names.stackExport)
  if (stack === undefined) return fail('stack-memory')
  const { memories: storage, dataSegments } = storageInventory(bytes)
  const [guest, control] = storage
  if (guest === undefined || control === undefined || control.shared || control.import !== null || control.minimum !== control.maximum) return fail('control-memory')
  // The native meter admits exactly one guest memory; Asyncify adds exactly one
  // private secondary memory. Memory64/multi-memory source programs are refused.
  const memories = [
    { ...guest, role: 'guest' as const, exports: exports.filter(item => item.kind === binaryen.ExternalMemory && item.value !== stack.value).map(item => item.name) },
    { ...control, role: 'control' as const, exports: aliases(binaryen.ExternalMemory, stack.value) },
  ]
  const tables = Array.from({ length: module.getNumTables() }, (_, index) => {
    const info = binaryen.getTableInfo(module.getTableByIndex(index))
    if (imported(info) !== null) fail('imported-table')
    bounded(info.initial, 1_000_000, 'table-size')
    return { import: null, exports: aliases(binaryen.ExternalTable, info.name), minimum: info.initial,
      maximum: info.max ?? null, reconstruction: 'fixed-by-module' as const }
  })
  const elementSegments = Array.from({ length: module.getNumElementSegments() }, (_, index) => {
    const info = binaryen.getElementSegmentInfo(module.getElementSegmentByIndex(index))
    bounded(info.data.length, 1_000_000, 'element-count')
    return { elements: info.data.length, reconstruction: 'fixed-by-module' as const }
  })
  return {
    format: NATIVE_CONTINUATION_INVENTORY, memories, globals, tables, dataSegments, elementSegments, functions,
    imports: WebAssembly.Module.imports(new WebAssembly.Module(bytes)),
    asyncifyStateGlobal: stateGlobal, pollEnabledGlobal: pollGlobal,
    obligations: {
      executor: 'single', passiveData: dataSegments.some(item => item.passive) ? 'audited-constructor-normalization' : 'none',
      mutableTables: 'refused', references: 'refused', exceptions: 'refused',
      hostFrames: 'adapter-inventory-required', imageGenerations: 'adapter-inventory-required', resources: 'adapter-inventory-required',
      ancestry: 'independent-verification-required',
    },
  }
}
