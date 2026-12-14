/** Offline, pinned Binaryen 123 compiler for the isolated portable-continuation experiment. */
import { WASI_EXT_IMPORT_MODULE } from '../../packages/materializer/src/wasm-instrumentation.js'
import binaryen from 'binaryen'
import { bytesToHex, sha256Sync } from '../../packages/canonical/src/index.js'
import { instrumentWasmModule, lowerWasmExceptions, WASM_FUEL_GLOBAL_EXPORT } from '../../packages/materializer/src/wasm-sandbox.js'
import { DYNAMIC_LINK_FUNCTIONS, isDynamicMain, parseSideModule } from '../../packages/materializer/src/wasm-dynamic-linking.js'
import {
  WASM_CONTINUATION_IMPORT_MODULE, WASM_CONTINUATION_IMPORT_NAME, WASM_CONTINUATION_MEMORY,
  WASM_CONTINUATION_PREFIX, WASM_CONTINUATION_STACK, WASM_CONTINUATION_TRANSFORM,
  type ContinuationEntry, type ContinuationGlobal, type ContinuationNumericType, type WasmContinuationProgram,
} from '../../packages/materializer/src/wasm-continuation-prototype.js'

const PAGE = 65_536
const reject = (feature: string): never => { throw new Error(`WASM_CONTINUATION_UNSUPPORTED:${feature}`) }
const hash = (bytes: Uint8Array): string => bytesToHex(sha256Sync(bytes))
const POLL = `${WASM_CONTINUATION_PREFIX}poll`

function numeric(type: binaryen.Type): ContinuationNumericType {
  if (type === binaryen.i32) return 'i32'
  if (type === binaryen.i64) return 'i64'
  if (type === binaryen.f32) return 'f32'
  if (type === binaryen.f64) return 'f64'
  return reject('reference_or_vector_value')
}
const numericTypes = (type: binaryen.Type): ContinuationNumericType[] => binaryen.expandType(type).map(numeric)

// Binaryen's public C API exposes expression mutation; its JS TypeScript declarations omit
// these setters. Keep this small typed bridge local to the pinned offline compiler.
type Setter = (...values: number[]) => void
const cApi = binaryen as unknown as Readonly<Record<string, Setter | undefined>>
const cGet = binaryen as unknown as Readonly<Record<string, ((...values: number[]) => number) | undefined>>
function set(name: string, ...values: number[]): void {
  const fn = cApi[`_Binaryen${name}`]
  if (fn === undefined) throw new Error(`WASM_CONTINUATION_COMPILER_API:${name}`)
  fn(...values)
}
function get(name: string, ...values: number[]): number {
  const fn = cGet[`_Binaryen${name}`]
  if (fn === undefined) throw new Error(`WASM_CONTINUATION_COMPILER_API:${name}`)
  return fn(...values)
}

/** Visit the entire supported IR; only compiler-created fuel guards gain a poll call. */
function instrumentPolls(module: binaryen.Module, expression: binaryen.ExpressionRef, fuelName: string,
  debit: { max: number; checks: number; bulk: boolean }): binaryen.ExpressionRef {
  if (expression === 0) return 0
  const info = binaryen.getExpressionInfo(expression)
  if (info.type !== binaryen.unreachable && info.type !== binaryen.none) numericTypes(info.type)
  const child = (name: string, value: binaryen.ExpressionRef): void => {
    if (value !== 0) set(name, expression, instrumentPolls(module, value, fuelName, debit))
  }
  const children = (name: string, values: readonly binaryen.ExpressionRef[]): void => {
    values.forEach((value, index) => set(name, expression, index, instrumentPolls(module, value, fuelName, debit)))
  }
  switch (info.id) {
    case binaryen.BlockId: children('BlockSetChildAt', (info as binaryen.BlockInfo).children); break
    case binaryen.IfId: {
      const branch = info as binaryen.IfInfo
      child('IfSetCondition', branch.condition)
      child('IfSetIfTrue', branch.ifTrue)
      child('IfSetIfFalse', branch.ifFalse)
      const condition = binaryen.getExpressionInfo(branch.condition)
      if (condition.id === binaryen.BinaryId) {
        const comparison = condition as binaryen.BinaryInfo
        const left = binaryen.getExpressionInfo(comparison.left)
        const right = binaryen.getExpressionInfo(comparison.right)
        const zero = right.id === binaryen.ConstId ? (right as binaryen.ConstInfo).value : null
        if (comparison.op === binaryen.LtSInt64 && left.id === binaryen.GlobalGetId &&
            (left as binaryen.GlobalGetInfo).name === fuelName && zero !== null && typeof zero === 'object' &&
            !Array.isArray(zero) && zero.low === 0 && zero.high === 0 &&
            binaryen.getExpressionInfo(branch.ifTrue).id === binaryen.UnreachableId && branch.ifFalse === 0) {
          debit.checks++
          return module.block(null, [expression, module.call(POLL, [], binaryen.none)])
        }
      }
      break
    }
    case binaryen.LoopId: child('LoopSetBody', (info as binaryen.LoopInfo).body); break
    case binaryen.BreakId: {
      const branch = info as binaryen.BreakInfo
      child('BreakSetCondition', branch.condition); child('BreakSetValue', branch.value); break
    }
    case binaryen.SwitchId: {
      const branch = info as binaryen.SwitchInfo
      child('SwitchSetCondition', branch.condition); child('SwitchSetValue', branch.value); break
    }
    case binaryen.CallId: children('CallSetOperandAt', (info as binaryen.CallInfo).operands); break
    case binaryen.CallIndirectId: {
      const call = info as binaryen.CallIndirectInfo
      child('CallIndirectSetTarget', call.target); children('CallIndirectSetOperandAt', call.operands); break
    }
    case binaryen.LocalSetId: child('LocalSetSetValue', (info as binaryen.LocalSetInfo).value); break
    case binaryen.GlobalSetId: {
      const global = info as binaryen.GlobalSetInfo
      if (global.name === fuelName) {
        const value = binaryen.getExpressionInfo(global.value)
        if (value.id === binaryen.BinaryId) {
          const right = binaryen.getExpressionInfo((value as binaryen.BinaryInfo).right)
          if (right.id === binaryen.ConstId) {
            const cost = (right as binaryen.ConstInfo).value
            if (typeof cost === 'object' && !Array.isArray(cost)) debit.max = Math.max(debit.max, cost.low >>> 0)
          }
        }
      }
      child('GlobalSetSetValue', global.value); break
    }
    case binaryen.LoadId: child('LoadSetPtr', (info as binaryen.LoadInfo).ptr); break
    case binaryen.StoreId: {
      const store = info as binaryen.StoreInfo
      child('StoreSetPtr', store.ptr); child('StoreSetValue', store.value); break
    }
    case binaryen.UnaryId: child('UnarySetValue', (info as binaryen.UnaryInfo).value); break
    case binaryen.BinaryId: {
      const operation = info as binaryen.BinaryInfo
      child('BinarySetLeft', operation.left); child('BinarySetRight', operation.right); break
    }
    case binaryen.SelectId: {
      const selection = info as binaryen.SelectInfo
      child('SelectSetIfTrue', selection.ifTrue); child('SelectSetIfFalse', selection.ifFalse)
      child('SelectSetCondition', selection.condition); break
    }
    case binaryen.DropId: child('DropSetValue', (info as binaryen.DropInfo).value); break
    case binaryen.ReturnId: child('ReturnSetValue', (info as binaryen.ReturnInfo).value); break
    case binaryen.MemoryGrowId: child('MemoryGrowSetDelta', (info as binaryen.MemoryGrowInfo).delta); break
    case binaryen.MemoryCopyId: {
      debit.bulk = true
      const copy = info as binaryen.MemoryCopyInfo
      child('MemoryCopySetDest', copy.dest); child('MemoryCopySetSource', copy.source)
      child('MemoryCopySetSize', copy.size); break
    }
    case binaryen.MemoryFillId: {
      debit.bulk = true
      const fill = info as binaryen.MemoryFillInfo
      child('MemoryFillSetDest', fill.dest); child('MemoryFillSetValue', fill.value)
      child('MemoryFillSetSize', fill.size); break
    }
    case binaryen.TupleMakeId: children('TupleMakeSetOperandAt', (info as binaryen.TupleMakeInfo).operands); break
    case binaryen.TupleExtractId: child('TupleExtractSetTuple', (info as binaryen.TupleExtract).tuple); break
    case binaryen.MemoryInitId: case binaryen.DataDropId: return reject('passive_segment_state')
    case binaryen.TableGetId: case binaryen.TableSetId: case binaryen.TableGrowId:
    case binaryen.TableFillId: case binaryen.TableCopyId: return reject('mutable_table_state')
    case binaryen.NopId: case binaryen.LocalGetId: case binaryen.GlobalGetId: case binaryen.ConstId:
    case binaryen.MemorySizeId: case binaryen.UnreachableId: break
    default: return reject(`expression_${info.id}`)
  }
  return expression
}

const PASS_KEYS = [
  'asyncify-imports', 'asyncify-ignore-imports', 'asyncify-ignore-indirect', 'asyncify-onlylist',
  'asyncify-whitelist', 'asyncify-removelist', 'asyncify-blacklist', 'asyncify-addlist',
  'asyncify-propagate-addlist', 'asyncify-relocatable', 'asyncify-asserts', 'asyncify-verbose',
  'asyncify-memory', 'asyncify-in-secondary-memory', 'asyncify-secondary-memory-size',
]

/**
 * Prepare ordinary guest code; it contains no cooperative yield calls. Unsupported hidden
 * state is rejected before execution. Static tables are restored by instantiation of the same
 * pinned code; no supported instruction or host can mutate them.
 *
 * A dynamic main (it imports `env.dlopen`) and a side module (`side: true`, the `.so` bytes) are
 * compiled to share one process (docs/WASI_DYNAMIC_LINKING.md): the main exports its Asyncify
 * state, and a side module imports that state, the Asyncify stack, the counters and its memory
 * and table, so an unwind saves the frames of every module into one stack. A side module and its
 * main must use the same `stackMemoryBytes`.
 */
export function compileWasmContinuationPrototype(
  source: Uint8Array,
  options: {
    readonly maxMemoryBytes: number; readonly stackMemoryBytes?: number; readonly maxCounterBytes?: number
    readonly allowWasi?: boolean; readonly side?: boolean
  },
): Promise<WasmContinuationProgram> {
  try {
    const raw = new Uint8Array(source)
    const { maxMemoryBytes, stackMemoryBytes = 4 * PAGE, maxCounterBytes = 32, allowWasi = false } = options
    if (!Number.isSafeInteger(maxMemoryBytes) || maxMemoryBytes < PAGE || maxMemoryBytes % PAGE !== 0 ||
        !Number.isSafeInteger(stackMemoryBytes) || stackMemoryBytes < PAGE || stackMemoryBytes % PAGE !== 0 ||
        stackMemoryBytes >= 2 ** 32 || maxMemoryBytes >= 2 ** 32 || raw.length > maxMemoryBytes ||
        !Number.isSafeInteger(maxCounterBytes) || maxCounterBytes < 8 || maxCounterBytes > 1024) {
      throw new Error('WASM_CONTINUATION_LIMIT_INVALID')
    }
    const side = options.side === true
    const dynamic = !side && isDynamicMain(raw)
    // Exceptions become plain control flow first: Asyncify cannot suspend inside a handler.
    const lowered = side ? lowerWasmExceptions(parseSideModule(raw).prepared, 'side')
      : lowerWasmExceptions(raw, dynamic ? 'main' : 'static')
    const instrumented = instrumentWasmModule(lowered, {
      memoryMaxBytes: maxMemoryBytes,
      ...(allowWasi && !side ? { allowWasiImports: true, allowProcImports: true, allowHttpWait: true } : {}),
      ...(side ? { linking: 'side' as const } : dynamic ? { linking: 'main' as const } : {}),
    })
    const module = binaryen.readBinary(instrumented.bytes)
    const settings = {
      optimize: binaryen.getOptimizeLevel(), shrink: binaryen.getShrinkLevel(), debug: binaryen.getDebugInfo(),
      fastMath: binaryen.getFastMath(), lowMemoryUnused: binaryen.getLowMemoryUnused(), zeroFilledMemory: binaryen.getZeroFilledMemory(),
    }
    try {
      // Pin the whole transformation and emission, not just the Asyncify pass. Ambient debug
      // or optimization settings must not change the prepared program's identity.
      binaryen.setOptimizeLevel(0); binaryen.setShrinkLevel(0); binaryen.setDebugInfo(false)
      binaryen.setFastMath(false); binaryen.setLowMemoryUnused(false); binaryen.setZeroFilledMemory(false)
      module.setFeatures(binaryen.Features.All)
      const entries: ContinuationEntry[] = []
      for (let i = 0; i < module.getNumExports(); i++) {
        const exported = binaryen.getExportInfo(module.getExportByIndex(i))
        if (exported.name.length > 1024) reject('export_name_limit')
        if (exported.name.startsWith(WASM_CONTINUATION_PREFIX) || exported.name.startsWith('asyncify_')) reject('reserved_export')
        if (exported.kind === binaryen.ExternalFunction) {
          const fn = binaryen.getFunctionInfo(module.getFunction(exported.value))
          entries.push({ name: exported.name, params: numericTypes(fn.params), results: numericTypes(fn.results) })
        }
      }
      const functions = Array.from({ length: module.getNumFunctions() }, (_, i) => module.getFunctionByIndex(i))
      for (const fn of functions) {
        const info = binaryen.getFunctionInfo(fn)
        if (info.module !== '' && info.module !== null) {
          const allowedWasiMod = allowWasi && (info.module === 'wasi_snapshot_preview1' || info.module === 'chronolog_proc' || info.module === WASI_EXT_IMPORT_MODULE)
          const allowedLink = info.module === 'env' && (side || (dynamic && Object.hasOwn(DYNAMIC_LINK_FUNCTIONS, info.base ?? '')))
          if (!allowedWasiMod && !allowedLink) reject('host_import')
        }
        numericTypes(info.params); numericTypes(info.results); info.vars.forEach(numeric)
      }
      for (let i = 0; i < module.getNumGlobals(); i++) numeric(binaryen.getGlobalInfo(module.getGlobalByIndex(i)).type)
      for (let i = 0; i < module.getNumMemorySegments(); i++) {
        // The metering pass strips names; Binaryen 123 names segments "0", "1", ... .
        // Its published typings incorrectly describe a numeric-index method. The real JS
        // API takes the segment name. Positive active-data tests exercise this path too.
        const segments = module as binaryen.Module & { getMemorySegmentInfo(name: string): binaryen.MemorySegmentInfo }
        if (segments.getMemorySegmentInfo(String(i)).passive) reject('passive_segment_state')
      }
      let tableEntries = 0
      for (let i = 0; i < module.getNumTables(); i++) {
        const tableRef = module.getTableByIndex(i)
        if (get('TableGetType', tableRef) !== binaryen.funcref) reject('reference_table')
        const table = binaryen.getTableInfo(tableRef)
        if (table.module !== '' && table.module !== null && !side) reject('table_import')
        tableEntries += table.initial
      }
      for (let i = 0; i < module.getNumElementSegments(); i++) {
        if (get('ElementSegmentIsPassive', module.getElementSegmentByIndex(i)) !== 0) reject('passive_element_segment')
      }
      if (tableEntries > maxMemoryBytes / 8) reject('table_limit')
      // The metering pass strips name sections. Binaryen 123 names the first memory "0".
      // If the original pure function has no memory, this new memory is unreachable by its code.
      if (!module.hasMemory()) module.setMemory(1, maxMemoryBytes / PAGE, null, null, false, false, '0')
      // A side module's memory is the main's.
      if (!side) module.addMemoryExport('0', WASM_CONTINUATION_MEMORY)
      const importedGlobal = (base: string): string => {
        for (let i = 0; i < module.getNumGlobals(); i++) {
          const global = binaryen.getGlobalInfo(module.getGlobalByIndex(i))
          if (global.module === 'env' && global.base === base) return global.name
        }
        return reject('counter_import')
      }
      const fuelName = side ? importedGlobal(WASM_FUEL_GLOBAL_EXPORT) : binaryen.getExportInfo(module.getExport(WASM_FUEL_GLOBAL_EXPORT)).value
      module.addFunctionImport(POLL, WASM_CONTINUATION_IMPORT_MODULE, WASM_CONTINUATION_IMPORT_NAME, binaryen.none, binaryen.none)
      const debit = { max: 0, checks: 0, bulk: false }
      for (const fn of functions) {
        const info = binaryen.getFunctionInfo(fn)
        if (info.module !== '' && info.module !== null) continue
        if (info.body === 0) continue
        set('FunctionSetBody', fn, instrumentPolls(module, info.body, fuelName, debit))
      }
      if (debit.checks === 0 && functions.length > 0) throw new Error('WASM_CONTINUATION_NO_CHECKPOINT_SITES')
      const saved = PASS_KEYS.map(key => [key, binaryen.getPassArgument(key)] as const)
      try {
        for (const key of PASS_KEYS) binaryen.setPassArgument(key, null)
        // A side module's calls into the other modules may suspend, like its polls.
        binaryen.setPassArgument('asyncify-imports', `${WASM_CONTINUATION_IMPORT_MODULE}.${WASM_CONTINUATION_IMPORT_NAME}${side ? ',env.*' : ''}`)
        binaryen.setPassArgument('asyncify-in-secondary-memory', '1')
        binaryen.setPassArgument('asyncify-secondary-memory-size', String(stackMemoryBytes / PAGE))
        if (side) binaryen.setPassArgument('asyncify-relocatable', '1')
        module.runPasses(['asyncify'])
      } finally {
        for (const [key, value] of saved) binaryen.setPassArgument(key, value)
      }
      if (side) {
        // One Asyncify stack for the process: the main's.
        module.addMemoryImport('asyncify_memory', 'env', WASM_CONTINUATION_STACK)
      } else {
        module.addMemoryExport('asyncify_memory', WASM_CONTINUATION_STACK)
        // The state a side module's Asyncify code imports.
        if (dynamic) for (const name of ['__asyncify_state', '__asyncify_data']) module.addGlobalExport(name, name)
      }
      const globals: ContinuationGlobal[] = []
      for (let i = 0; i < module.getNumGlobals(); i++) {
        const global = binaryen.getGlobalInfo(module.getGlobalByIndex(i))
        const type = numeric(global.type)
        // An imported global belongs to the main or the host, which restore it.
        if (!global.mutable || (global.module !== '' && global.module !== null)) continue
        const exportName = `${WASM_CONTINUATION_PREFIX}global_${i}`
        module.addGlobalExport(global.name, exportName)
        if (type === 'f32' || type === 'f64') {
          const wide = type === 'f64', integer = wide ? binaryen.i64 : binaryen.i32
          const getBits = `${exportName}_get_bits`, setBits = `${exportName}_set_bits`
          module.addFunction(getBits, binaryen.none, integer, [], wide
            ? module.i64.reinterpret(module.global.get(global.name, global.type))
            : module.i32.reinterpret(module.global.get(global.name, global.type)))
          module.addFunctionExport(getBits, getBits)
          module.addFunction(setBits, integer, binaryen.none, [], module.global.set(global.name, wide
            ? module.f64.reinterpret(module.local.get(0, integer))
            : module.f32.reinterpret(module.local.get(0, integer))))
          module.addFunctionExport(setBits, setBits)
          globals.push({ exportName, type, getBits, setBits })
        } else globals.push({ exportName, type })
      }
      if (!module.validate()) throw new Error('WASM_CONTINUATION_TRANSFORM_INVALID')
      const bytes = new Uint8Array(module.emitBinary())
      if (!WebAssembly.validate(bytes)) throw new Error('WASM_CONTINUATION_ENGINE_FEATURES')
      return Promise.resolve({
        format: WASM_CONTINUATION_TRANSFORM, sourceHash: hash(raw), moduleHash: hash(bytes), bytes,
        maxMemoryBytes, stackMemoryBytes, globals, entries, maxStaticFuelDebit: debit.max,
        maxFuelDebit: Math.max(debit.max, debit.bulk ? 67_108_863 : 0), maxCounterBytes,
      })
    } finally {
      module.dispose()
      binaryen.setOptimizeLevel(settings.optimize); binaryen.setShrinkLevel(settings.shrink); binaryen.setDebugInfo(settings.debug)
      binaryen.setFastMath(settings.fastMath); binaryen.setLowMemoryUnused(settings.lowMemoryUnused); binaryen.setZeroFilledMemory(settings.zeroFilledMemory)
    }
  } catch (error) { return Promise.reject(error) }
}
