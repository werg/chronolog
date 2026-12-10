/**
 * Offline compiler for explicitly audited, source-pinned native Wasm fixtures.
 * This is not a production admission profile. In particular, the fixture's constructors must
 * normalize passive data before any checkpoint; a portable codec for arbitrary dropped segments,
 * host imports, mutable tables, or exceptions is not supplied here.
 */
import binaryen from 'binaryen'
import { validateNativeContinuationInventory, type NativeContinuationInventory } from './native-program-inventory.mjs'
import { bytesToHex, sha256Sync, utf8 } from '../../packages/canonical/src/index.js'
import {
  instrumentPinnedNativeWasm, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT,
} from '../../packages/materializer/src/wasm-instrumentation.js'
import {
  inventoryPinnedNativeContinuation, NATIVE_CONTINUATION_MAX_SOURCE_BYTES,
  type NativeContinuationInventory as NativeReconstructionInventory,
} from './native-continuation-inventory.js'

const PAGE = 65_536
const PREFIX = '__chronolog_native_'
const POLL = `${PREFIX}poll`
export const NATIVE_CONTINUATION_IMPORT_MODULE = 'chronolog_native_continuation'
export const NATIVE_CONTINUATION_STACK = `${PREFIX}stack`
export const NATIVE_CONTINUATION_POLL_ENABLED = `${PREFIX}poll_enabled`
export const NATIVE_CONTINUATION_TRANSFORM = 'chronolog-native-continuation-experiment/v1'
const hash = (bytes: Uint8Array): string => bytesToHex(sha256Sync(bytes))
function reject(feature: string): never { throw new Error(`NATIVE_CONTINUATION_UNSUPPORTED:${feature}`) }

const PASS_KEYS = [
  'asyncify-imports', 'asyncify-ignore-imports', 'asyncify-ignore-indirect', 'asyncify-onlylist',
  'asyncify-whitelist', 'asyncify-removelist', 'asyncify-blacklist', 'asyncify-addlist',
  'asyncify-propagate-addlist', 'asyncify-relocatable', 'asyncify-asserts', 'asyncify-verbose',
  'asyncify-memory', 'asyncify-in-secondary-memory', 'asyncify-secondary-memory-size',
]

export interface PinnedNativeContinuationOptions {
  /** Hash of these exact bytes, after any separately pinned native wait/notify normalization. */
  readonly expectedSourceHash: string
  readonly maxMemoryBytes: number
  readonly stackMemoryBytes: number
  /** Hard bound for each original construction and each host reconstruction normalization. */
  readonly constructorFuelLimit: number
  /** Existing export aliases recorded by a separately pinned normalizer before names are lost. */
  readonly originalGlobals?: readonly { readonly internal: string; readonly exported: string }[]
}

export interface PinnedNativeContinuationProgram {
  /** Independently reconstructed from emitted bytes, not Binaryen symbol metadata. */
  readonly inventory: NativeContinuationInventory
  readonly transform: typeof NATIVE_CONTINUATION_TRANSFORM
  readonly sourceHash: string
  readonly hash: string
  readonly bytes: Uint8Array<ArrayBuffer>
  readonly size: number
  readonly maxMemoryBytes: number
  readonly maxFuelDebit: number
  readonly meteringSites: number
  /** Original normalized index, only when no post-start call or reference exists. */
  readonly unpolledStartFunctionIndex: number | null
  readonly constructorFuelLimit: number
  readonly stackPages: number
  readonly stackExport: string
  readonly pollEnabledExport: string
  readonly fuelImport: { readonly module: string; readonly name: string }
  readonly depthImport: { readonly module: string; readonly name: string }
  readonly pollImport: { readonly module: string; readonly name: string }
  /** Per-instance i32 globals, excluding the two separately retained imported ledgers. */
  readonly globals: readonly string[]
  /** The fixture's original mutable globals, before normalization strips their names. */
  readonly mutable: readonly { readonly internal: string; readonly exported: string }[]
  /** Complete reconstruction inventory. Passive segments still require a pinned constructor audit. */
  readonly reconstructionInventory: NativeReconstructionInventory
}

function wholePages(value: number, label: string): number {
  if (!Number.isSafeInteger(value) || value < PAGE || value > 0x1_0000_0000 || value % PAGE !== 0) {
    throw new Error(`NATIVE_CONTINUATION_INVALID_${label}`)
  }
  return value / PAGE
}

/**
 * The native adapter owns constructor execution. A NEW instance uses the remaining real hard
 * budget, bounded by constructorFuelLimit; it must not receive renewed execution credit.
 * Reconstructing an EXISTING checkpoint instead uses bounded normalization credit, then restores
 * the saved semantic fuel/depth and memory. That work is verifier overhead, without guest clock
 * or effect events. Polls stay disabled until instance registration. The host must stage failures.
 */
export function compilePinnedNativeWasmContinuation(
  input: Uint8Array, options: PinnedNativeContinuationOptions,
  diagnostics?: {
    readonly onMetered?: (bytes: Uint8Array<ArrayBuffer>) => void
    readonly onStage?: (stage: string) => void
  },
): PinnedNativeContinuationProgram {
  if (input.byteLength > NATIVE_CONTINUATION_MAX_SOURCE_BYTES) throw new Error('NATIVE_CONTINUATION_SOURCE_SIZE')
  const source = new Uint8Array(input)
  const sourceHash = hash(source)
  if (sourceHash !== options.expectedSourceHash || !/^[0-9a-f]{64}$/.test(options.expectedSourceHash)) {
    throw new Error('NATIVE_CONTINUATION_SOURCE_HASH')
  }
  if (!WebAssembly.validate(source)) throw new Error('NATIVE_CONTINUATION_INVALID_MODULE')
  wholePages(options.maxMemoryBytes, 'MEMORY')
  const stackPages = wholePages(options.stackMemoryBytes, 'STACK')
  if (stackPages > 256) throw new Error('NATIVE_CONTINUATION_INVALID_STACK')
  if (!Number.isSafeInteger(options.constructorFuelLimit) || options.constructorFuelLimit <= 0) {
    throw new Error('NATIVE_CONTINUATION_INVALID_CONSTRUCTOR_FUEL')
  }

  const settings = PASS_KEYS.map(key => [key, binaryen.getPassArgument(key)] as const)
  const optimize = binaryen.getOptimizeLevel(), shrink = binaryen.getShrinkLevel()
  const debug = binaryen.getDebugInfo(), fastMath = binaryen.getFastMath()
  const lowMemory = binaryen.getLowMemoryUnused(), zeroMemory = binaryen.getZeroFilledMemory()
  let module: binaryen.Module | null = null
  let stage = 'read normalized source'
  try {
    module = binaryen.readBinary(source)
    binaryen.setOptimizeLevel(0); binaryen.setShrinkLevel(0); binaryen.setDebugInfo(false)
    binaryen.setFastMath(false); binaryen.setLowMemoryUnused(false); binaryen.setZeroFilledMemory(false)
    for (const key of PASS_KEYS) binaryen.setPassArgument(key, null)
    module.setFeatures(binaryen.Features.All)
    stage = 'bind original globals'
    const originalExports = new Map<string, binaryen.ExportInfo>()
    for (let index = 0; index < module.getNumExports(); index++) {
      const info = binaryen.getExportInfo(module.getExportByIndex(index))
      const { name } = info
      originalExports.set(name, info)
      if (name.startsWith(PREFIX) || name.startsWith('asyncify_') ||
          name === WASM_FUEL_GLOBAL_EXPORT || name === WASM_DEPTH_GLOBAL_EXPORT) {
        reject('reserved_export')
      }
    }
    const originalImports = WebAssembly.Module.imports(new WebAssembly.Module(source))
    if (originalImports.some(item => item.module === NATIVE_CONTINUATION_IMPORT_MODULE)) reject('reserved_import')
    const originalNames = new Map<string, string>()
    const labels = new Set<string>()
    if (options.originalGlobals !== undefined) {
      for (const mapping of options.originalGlobals) {
        const exported = originalExports.get(mapping.exported)
        if (exported === undefined || exported.kind !== binaryen.ExternalGlobal || mapping.internal.length === 0 ||
            mapping.internal.includes('\0') || labels.has(mapping.internal) || originalNames.has(exported.value)) {
          reject('original_global_map')
        }
        const info = binaryen.getGlobalInfo(module.getGlobal(exported.value))
        if (!info.mutable || info.type !== binaryen.i32) reject('original_global_map')
        labels.add(mapping.internal)
        originalNames.set(info.name, mapping.internal)
      }
    }
    const mutable: { internal: string; exported: string }[] = []
    for (let index = 0; index < module.getNumGlobals(); index++) {
      const info = binaryen.getGlobalInfo(module.getGlobalByIndex(index))
      if (!info.mutable) continue
      // The exact native fixtures use i32 mutable globals. Other types require a bit codec,
      // rather than serializing JS numbers (NaNs and signed zero would not survive JSON).
      if (info.type !== binaryen.i32) reject('mutable_global_type')
      const internal = originalNames.get(info.name) ?? info.name
      if (options.originalGlobals !== undefined && !originalNames.has(info.name)) reject('original_global_map_incomplete')
      // The alias encodes the semantic name, making the final bytecode hash commit to the map.
      const exported = `${PREFIX}original_${index}_${bytesToHex(utf8(internal))}`
      module.addGlobalExport(info.name, exported)
      mutable.push({ internal, exported })
    }
    const enabledGlobalIndex = module.getNumGlobals()
    stage = 'add guarded polling controls'
    module.addGlobal(NATIVE_CONTINUATION_POLL_ENABLED, binaryen.i32, true, module.i32.const(0))
    module.addGlobalExport(NATIVE_CONTINUATION_POLL_ENABLED, NATIVE_CONTINUATION_POLL_ENABLED)
    module.addFunctionImport(POLL, NATIVE_CONTINUATION_IMPORT_MODULE, 'poll', binaryen.none, binaryen.none)
    const normalized = new Uint8Array(module.emitBinary())
    const imports = WebAssembly.Module.imports(new WebAssembly.Module(normalized))
      .filter(item => item.kind === 'function')
    const functionIndex = imports.findIndex(item => item.module === NATIVE_CONTINUATION_IMPORT_MODULE && item.name === 'poll')
    if (functionIndex < 0) throw new Error('NATIVE_CONTINUATION_POLL_IMPORT')
    stage = 'meter normalized bytecode'
    const metered = instrumentPinnedNativeWasm(normalized, {
      expectedSourceHash: hash(normalized), memoryMaxBytes: options.maxMemoryBytes,
      poll: { functionIndex, enabledGlobalIndex },
    })
    if (!WebAssembly.validate(metered.bytes)) throw new Error('NATIVE_CONTINUATION_METER_INVALID')
    diagnostics?.onMetered?.(new Uint8Array(metered.bytes))
    stage = 'read metered bytecode'
    module.dispose()
    module = null
    module = binaryen.readBinary(metered.bytes)
    module.setFeatures(binaryen.Features.All)
    stage = 'bind shared ledgers'
    const fuelName = binaryen.getExportInfo(module.getExport(WASM_FUEL_GLOBAL_EXPORT)).value
    const depthName = binaryen.getExportInfo(module.getExport(WASM_DEPTH_GLOBAL_EXPORT)).value
    module.removeGlobal(fuelName)
    module.addGlobalImport(fuelName, NATIVE_CONTINUATION_IMPORT_MODULE, 'fuel', binaryen.i64, true)
    module.removeGlobal(depthName)
    module.addGlobalImport(depthName, NATIVE_CONTINUATION_IMPORT_MODULE, 'depth', binaryen.i32, true)
    binaryen.setPassArgument('asyncify-imports', imports.map(item => `${item.module}.${item.name}`).join(','))
    binaryen.setPassArgument('asyncify-in-secondary-memory', '1')
    binaryen.setPassArgument('asyncify-secondary-memory-size', String(stackPages))
    stage = 'asyncify metered code'
    diagnostics?.onStage?.(stage)
    module.runPasses(['asyncify'])
    // Asyncify flattens every value into temporaries. Large linker constructors can exceed
    // engine local-count limits even though only a handful are live. Reuse disjoint live ranges
    // after the control-stack transform; original hard costs and poll positions stay fixed.
    // Simplify and remove unused flattened locals first. CoalesceLocals has nonlinear cost in
    // the remaining local count; feeding it an enormous unsimplified constructor is avoidable.
    for (const pass of ['simplify-locals', 'reorder-locals', 'coalesce-locals']) {
      stage = pass
      diagnostics?.onStage?.(stage)
      module.runPasses([pass])
    }
    stage = 'export continuation state'
    module.addMemoryExport('asyncify_memory', NATIVE_CONTINUATION_STACK)
    const globals: string[] = []
    for (let index = 0; index < module.getNumGlobals(); index++) {
      const info = binaryen.getGlobalInfo(module.getGlobalByIndex(index))
      if (!info.mutable || info.name === fuelName || info.name === depthName) continue
      if (info.type !== binaryen.i32) reject('transformed_global_type')
      const exported = `${PREFIX}saved_${index}`
      module.addGlobalExport(info.name, exported)
      globals.push(exported)
    }
    if (!module.validate()) throw new Error('NATIVE_CONTINUATION_TRANSFORM_INVALID')
    stage = 'emit prepared bytecode'
    const bytes = new Uint8Array(module.emitBinary())
    stage = 'audit emitted continuation state'
    const prepared: Omit<PinnedNativeContinuationProgram, 'inventory' | 'reconstructionInventory'> = {
      transform: NATIVE_CONTINUATION_TRANSFORM, sourceHash, hash: hash(bytes), bytes, size: bytes.length,
      maxMemoryBytes: metered.maxMemoryBytes, maxFuelDebit: metered.maxFuelDebit, meteringSites: metered.meteringSites,
      unpolledStartFunctionIndex: metered.unpolledStartFunctionIndex,
      constructorFuelLimit: options.constructorFuelLimit, stackPages, stackExport: NATIVE_CONTINUATION_STACK,
      pollEnabledExport: NATIVE_CONTINUATION_POLL_ENABLED,
      fuelImport: { module: NATIVE_CONTINUATION_IMPORT_MODULE, name: 'fuel' },
      depthImport: { module: NATIVE_CONTINUATION_IMPORT_MODULE, name: 'depth' },
      pollImport: { module: NATIVE_CONTINUATION_IMPORT_MODULE, name: 'poll' },
      globals, mutable,
    }
    // First check the emitted bytes independently, including their size, Wasm
    // validation, alias coverage and segment lifetime. Then audit reconstruction.
    const inventory = validateNativeContinuationInventory(prepared, bytes)
    stage = 'reconcile reconstruction obligations'
    const reconstructionInventory = inventoryPinnedNativeContinuation(module, bytes, {
      fuel: fuelName, depth: depthName, saved: globals, stackExport: NATIVE_CONTINUATION_STACK,
      pollEnabledExport: NATIVE_CONTINUATION_POLL_ENABLED,
    })
    if (inventory.controls.asyncifyState !== reconstructionInventory.asyncifyStateGlobal ||
        inventory.controls.pollEnabled !== reconstructionInventory.pollEnabledGlobal) {
      throw new Error('NATIVE_CONTINUATION_CONTROL_MISMATCH')
    }
    return { ...prepared, inventory, reconstructionInventory }
  } catch (error) {
    throw new Error(`NATIVE_CONTINUATION_COMPILER:${stage}:${error instanceof Error ? error.message : String(error)}`, { cause: error })
  } finally {
    module?.dispose()
    for (const [key, value] of settings) binaryen.setPassArgument(key, value)
    binaryen.setOptimizeLevel(optimize); binaryen.setShrinkLevel(shrink); binaryen.setDebugInfo(debug)
    binaryen.setFastMath(fastMath); binaryen.setLowMemoryUnused(lowMemory); binaryen.setZeroFilledMemory(zeroMemory)
  }
}
