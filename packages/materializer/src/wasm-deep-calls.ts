/**
 * The deep-call compiler: a program whose calls nest deeper than an engine's stack holds becomes one
 * whose further frames lie in a memory of its own (docs/WASM_DEEP_CALLS.md). A build step: its output
 * is an ordinary module with a hash of its own, and the depth at which frames move is counted in the
 * program, so it is the same on every device.
 *
 * Every function that can call itself, directly or by way of others, is there twice. The first copy
 * runs as ever and only counts how deep it is. Past `shallowDepth` the second one runs, whose frames
 * Asyncify can write to memory and bring back. It runs in chunks of `chunkDepth`: a full chunk opens
 * another on the engine's stack, and when `CHUNKS` are full all their frames move to memory and the
 * next call starts on an empty stack. When that call returns, only the innermost chunk comes back, so
 * a program that goes up and down by less than a chunk moves nothing.
 *
 * Pinned to Binaryen 123, which loads on first use.
 */
import type binaryen from 'binaryen'
import { assertWasmEngineLimits } from './wasm-engine-limits.js'
import { lowerWasmExceptions } from './wasm-exception-lowering.js'
import { WASM_LOCALS_PER_DEPTH_UNIT, WASM_MAX_CALL_DEPTH, WASM_OUT_OF_FRAMES_EXPORT } from './wasm-instrumentation.js'

type Binaryen = typeof binaryen
type Expression = binaryen.ExpressionRef
type Type = binaryen.Type

export interface DeepCallOptions {
  /** The memory for frames, in whole pages of 64 KiB: a second memory of this fixed size. Default 16 MiB. */
  readonly frameMemoryBytes?: number
  /** Depth units (`WASM_MAX_CALL_DEPTH`) on the engine's stack before the copies that can move run. Default 200. */
  readonly shallowDepth?: number
  /** Depth units of a chunk that moves as one. Default 350. */
  readonly chunkDepth?: number
}

export interface DeepCallModule {
  readonly bytes: Uint8Array<ArrayBuffer>
  /** Functions with a second copy; 0 if no function can call itself, and `bytes` are then the input's. */
  readonly deepFunctions: number
}

const PAGE = 65_536
const DEFAULT_FRAME_BYTES = 256 * PAGE
/** Full chunks on the engine's stack at a time. With two, going up and down across a chunk's edge moves nothing. */
const CHUNKS = 2
/** Depth units left for the program's other functions and the few that move frames, and with those for frames that reach past a chunk's end. */
const OTHER_DEPTH = 40, DEPTH_RESERVE = 100
/** The metering adds this many locals to a function (`instrumentFunctionBody`). */
const METER_LOCALS = 3
const MAX_ARGUMENTS = 64
const RECORD_BYTES = 24
/** Room a chunk may need above the last: Asyncify checks only after it has written. */
const CHUNK_ROOM = 1 << 20
/** Stands for a function's weight until its locals are known. */
const WEIGHT = 0x5a00_0000
const MEMORY = 'asyncify_memory'
const STATE = '__asyncify_state', DATA = '__asyncify_data'
const NORMAL = 0, SAVING = 1, RESTORING = 2
/** A name no function of the program has: Binaryen names those of a binary by number or from its name section. */
const own = (name: string): string => `chronolog~${name}`

const reject = (feature: string): never => { throw new Error(`WASM_DEEP_CALLS_UNSUPPORTED:${feature}`) }

const PASS_KEYS = [
  'asyncify-imports', 'asyncify-ignore-imports', 'asyncify-ignore-indirect', 'asyncify-onlylist', 'asyncify-whitelist',
  'asyncify-removelist', 'asyncify-blacklist', 'asyncify-addlist', 'asyncify-propagate-addlist', 'asyncify-relocatable',
  'asyncify-asserts', 'asyncify-verbose', 'asyncify-memory', 'asyncify-in-secondary-memory', 'asyncify-secondary-memory-size',
]
const SHALLOW_CLEANUP = ['optimize-instructions', 'vacuum', 'coalesce-locals', 'reorder-locals']
const DEEP_CLEANUP = [
  'remove-unused-names', 'merge-blocks', 'simplify-locals-nostructure', 'vacuum', 'coalesce-locals', 'reorder-locals',
  'optimize-instructions', 'vacuum',
]

/** The names of the functions on a cycle of `calls`, by Tarjan's algorithm with a stack of its own. */
export function functionsOnCycles(calls: ReadonlyMap<string, ReadonlySet<string>>): Set<string> {
  const index = new Map<string, number>(), low = new Map<string, number>(), open = new Set<string>()
  const stack: string[] = [], found = new Set<string>()
  const work: { readonly name: string; readonly targets: readonly string[]; next: number }[] = []
  const visit = (name: string): void => {
    index.set(name, index.size)
    low.set(name, index.size - 1)
    stack.push(name)
    open.add(name)
    work.push({ name, targets: [...calls.get(name)!], next: 0 })
  }
  for (const root of calls.keys()) {
    if (!index.has(root)) visit(root)
    while (work.length > 0) {
      const top = work.at(-1)!, target = top.targets[top.next++]
      if (target !== undefined) {
        if (!calls.has(target)) continue
        if (!index.has(target)) visit(target)
        else if (open.has(target)) low.set(top.name, Math.min(low.get(top.name)!, index.get(target)!))
        continue
      }
      work.pop()
      const below = work.at(-1)
      if (below !== undefined) low.set(below.name, Math.min(low.get(below.name)!, low.get(top.name)!))
      if (low.get(top.name) !== index.get(top.name)) continue
      const part = stack.splice(stack.lastIndexOf(top.name))
      for (const name of part) {
        open.delete(name)
        if (part.length > 1 || calls.get(name)!.has(name)) found.add(name)
      }
    }
  }
  return found
}

/** Everything reachable from `from`, `from` included. */
function reachable(from: Iterable<string>, edges: ReadonlyMap<string, Iterable<string>>): Set<string> {
  const seen = new Set(from), open = [...seen]
  for (let name = open.pop(); name !== undefined; name = open.pop()) {
    for (const next of edges.get(name) ?? []) if (!seen.has(next)) { seen.add(next); open.push(next) }
  }
  return seen
}

/**
 * Compile `source` so that its calls may nest as deep as `frameMemoryBytes` holds frames. The result
 * does what `source` would on a stack without end, or stops with `WASM_OUT_OF_FRAMES_EXPORT` raised.
 * Exceptions are lowered first; a module in which nothing calls itself comes back as it is.
 */
export async function compileDeepCalls(source: Uint8Array, options: DeepCallOptions = {}): Promise<DeepCallModule> {
  const { frameMemoryBytes = DEFAULT_FRAME_BYTES, shallowDepth = 200, chunkDepth = 350 } = options
  if (!Number.isSafeInteger(frameMemoryBytes) || frameMemoryBytes % PAGE !== 0 || frameMemoryBytes < 2 * CHUNK_ROOM || frameMemoryBytes > 2 ** 31) {
    throw new Error('WASM_DEEP_CALLS_OPTIONS:frameMemoryBytes')
  }
  if (!Number.isSafeInteger(shallowDepth) || !Number.isSafeInteger(chunkDepth) || shallowDepth < 1 || chunkDepth < 1 ||
      shallowDepth + CHUNKS * chunkDepth > WASM_MAX_CALL_DEPTH - DEPTH_RESERVE) {
    throw new Error('WASM_DEEP_CALLS_OPTIONS:depth')
  }
  assertWasmEngineLimits(source)
  const lowered = lowerWasmExceptions(source)
  const { default: binaryen } = await import('binaryen')
  const module = binaryen.readBinary(lowered)
  const saved = PASS_KEYS.map(key => [key, binaryen.getPassArgument(key)] as const)
  const levels = [binaryen.getOptimizeLevel(), binaryen.getShrinkLevel()] as const
  try {
    for (const key of PASS_KEYS) binaryen.setPassArgument(key, null)
    // Level 1 merges temporaries before Asyncify adds the code that saves them: a tenth of the frame
    binaryen.setOptimizeLevel(1)
    binaryen.setShrinkLevel(0)
    const deepFunctions = rewrite(binaryen, module, frameMemoryBytes, shallowDepth, chunkDepth)
    if (deepFunctions === 0) return { bytes: new Uint8Array(source), deepFunctions }
    if (!module.validate()) throw new Error('WASM_DEEP_CALLS_INVALID_OUTPUT')
    const bytes = new Uint8Array(module.emitBinary())
    assertWasmEngineLimits(bytes)
    return { bytes, deepFunctions }
  } finally {
    for (const [key, value] of saved) binaryen.setPassArgument(key, value)
    binaryen.setOptimizeLevel(levels[0])
    binaryen.setShrinkLevel(levels[1])
    module.dispose()
  }
}

function rewrite(binaryen: Binaryen, module: binaryen.Module, frameBytes: number, shallowDepth: number, chunkDepth: number): number {
  const { i32, i64, f32, f64, none, Features } = binaryen
  const raw = binaryen as unknown as Record<string, (...args: readonly unknown[]) => number>
  const api = (name: string, ...args: readonly unknown[]): number => raw[`_Binaryen${name}`]!(...args)
  const setTarget = (call: Expression, target: string): void => {
    (binaryen as unknown as { Call: { setTarget(call: number, target: string): void } }).Call.setTarget(call, target)
  }
  const { BulkMemoryOpt } = Features as unknown as { readonly BulkMemoryOpt: number } // Not in Binaryen's types
  module.setFeatures(module.getFeatures() | Features.MultiMemory | Features.BulkMemory | BulkMemoryOpt |
    Features.MutableGlobals | Features.NontrappingFPToInt | Features.SignExt)
  const types = (type: Type): Type[] => binaryen.expandType(type)

  // --- The program's functions, and who calls whom
  interface Fn { readonly params: Type; readonly results: Type; readonly vars: Type[]; readonly body: Expression }
  const functions = new Map<string, Fn>()
  for (let i = 0; i < module.getNumFunctions(); i++) {
    const { name, module: from, params, results, vars, body } = binaryen.getFunctionInfo(module.getFunctionByIndex(i))
    if (from === '' || from === null) functions.set(name, { params, results, vars, body })
  }
  const signature = (params: Type, results: Type): string => `${types(params).join()}>${types(results).join()}`
  const bySignature = new Map<string, Set<string>>()
  for (let i = 0; i < module.getNumElementSegments(); i++) {
    for (const name of binaryen.getElementSegmentInfo(module.getElementSegmentByIndex(i)).data) {
      const fn = functions.get(name)
      if (fn === undefined) continue // An import calls nothing of the program's
      const key = signature(fn.params, fn.results), group = bySignature.get(key)
      if (group === undefined) bySignature.set(key, new Set([name]))
      else group.add(name)
    }
  }
  const calledByTable = (call: Expression): ReadonlySet<string> =>
    bySignature.get(signature(api('CallIndirectGetParams', call), api('CallIndirectGetResults', call))) ?? new Set()

  type Change = (expression: Expression, info: binaryen.ExpressionInfo) => Expression
  /** Every node after its children; `change` may put another in its place. */
  const walk = (expression: Expression, change: Change): Expression => {
    if (expression === 0) return 0
    const info = binaryen.getExpressionInfo(expression)
    const child = (name: string, value: Expression): void => {
      const next = walk(value, change)
      if (next !== value) api(name, expression, next)
    }
    const children = (name: string, values: readonly Expression[]): void => {
      values.forEach((value, i) => {
        const next = walk(value, change)
        if (next !== value) api(name, expression, i, next)
      })
    }
    switch (info.id) {
      case binaryen.BlockId: children('BlockSetChildAt', (info as binaryen.BlockInfo).children); break
      case binaryen.IfId: {
        const { condition, ifTrue, ifFalse } = info as binaryen.IfInfo
        child('IfSetCondition', condition); child('IfSetIfTrue', ifTrue); child('IfSetIfFalse', ifFalse); break
      }
      case binaryen.LoopId: child('LoopSetBody', (info as binaryen.LoopInfo).body); break
      case binaryen.BreakId: {
        const { condition, value } = info as binaryen.BreakInfo
        child('BreakSetCondition', condition); child('BreakSetValue', value); break
      }
      case binaryen.SwitchId: {
        const { condition, value } = info as binaryen.SwitchInfo
        child('SwitchSetCondition', condition); child('SwitchSetValue', value); break
      }
      case binaryen.CallId: {
        const call = info as binaryen.CallInfo
        if (call.isReturn) return reject('tail_call')
        children('CallSetOperandAt', call.operands); break
      }
      case binaryen.CallIndirectId: {
        const call = info as binaryen.CallIndirectInfo
        if (call.isReturn) return reject('tail_call')
        child('CallIndirectSetTarget', call.target); children('CallIndirectSetOperandAt', call.operands); break
      }
      case binaryen.LocalSetId: child('LocalSetSetValue', (info as binaryen.LocalSetInfo).value); break
      case binaryen.GlobalSetId: child('GlobalSetSetValue', (info as binaryen.GlobalSetInfo).value); break
      case binaryen.LoadId: child('LoadSetPtr', (info as binaryen.LoadInfo).ptr); break
      case binaryen.StoreId: {
        const { ptr, value } = info as binaryen.StoreInfo
        child('StoreSetPtr', ptr); child('StoreSetValue', value); break
      }
      case binaryen.UnaryId: child('UnarySetValue', (info as binaryen.UnaryInfo).value); break
      case binaryen.BinaryId: {
        const { left, right } = info as binaryen.BinaryInfo
        child('BinarySetLeft', left); child('BinarySetRight', right); break
      }
      case binaryen.SelectId: {
        const { ifTrue, ifFalse, condition } = info as binaryen.SelectInfo
        child('SelectSetIfTrue', ifTrue); child('SelectSetIfFalse', ifFalse); child('SelectSetCondition', condition); break
      }
      case binaryen.DropId: child('DropSetValue', (info as binaryen.DropInfo).value); break
      case binaryen.ReturnId: child('ReturnSetValue', (info as binaryen.ReturnInfo).value); break
      case binaryen.MemoryGrowId: child('MemoryGrowSetDelta', (info as binaryen.MemoryGrowInfo).delta); break
      case binaryen.MemoryInitId: {
        const { dest, offset, size } = info as binaryen.MemoryInitInfo
        child('MemoryInitSetDest', dest); child('MemoryInitSetOffset', offset); child('MemoryInitSetSize', size); break
      }
      case binaryen.MemoryCopyId: {
        const { dest, source, size } = info as binaryen.MemoryCopyInfo
        child('MemoryCopySetDest', dest); child('MemoryCopySetSource', source); child('MemoryCopySetSize', size); break
      }
      case binaryen.MemoryFillId: {
        const { dest, value, size } = info as binaryen.MemoryFillInfo
        child('MemoryFillSetDest', dest); child('MemoryFillSetValue', value); child('MemoryFillSetSize', size); break
      }
      case binaryen.TupleMakeId: children('TupleMakeSetOperandAt', (info as binaryen.TupleMakeInfo).operands); break
      case binaryen.TupleExtractId: child('TupleExtractSetTuple', (info as binaryen.TupleExtract).tuple); break
      case binaryen.NopId: case binaryen.LocalGetId: case binaryen.GlobalGetId: case binaryen.ConstId:
      case binaryen.MemorySizeId: case binaryen.UnreachableId: case binaryen.DataDropId: break
      default: return reject(`expression_${info.id}`)
    }
    return change(expression, info)
  }
  const change = (name: string, by: Change): void => {
    const fn = module.getFunction(name)
    api('FunctionSetBody', fn, walk(binaryen.getFunctionInfo(fn).body, by))
  }

  const calls = new Map<string, Set<string>>(), callers = new Map<string, Set<string>>()
  for (const name of functions.keys()) { calls.set(name, new Set()); callers.set(name, new Set()) }
  for (const [name, fn] of functions) {
    const targets = calls.get(name)!
    walk(fn.body, (expression, info) => {
      if (info.id === binaryen.CallId) targets.add((info as binaryen.CallInfo).target)
      if (info.id === binaryen.CallIndirectId) for (const target of calledByTable(expression)) targets.add(target)
      return expression
    })
    for (const target of targets) callers.get(target)?.add(name)
  }
  // Also the functions between two cycles: a chunk may lie across them.
  const cycles = functionsOnCycles(calls)
  const below = reachable(cycles, calls), above = reachable(cycles, callers)
  const deep = [...functions.keys()].filter(name => below.has(name) && above.has(name))
  if (deep.length === 0) return 0
  const isDeep = new Set(deep)
  if (deep.some(name => types(functions.get(name)!.params).length > MAX_ARGUMENTS)) reject('arguments')
  if (deep.some(name => types(functions.get(name)!.results).length > 1)) reject('multi_value')

  // --- The counters
  const c = (value: number): Expression => module.i32.const(value)
  const global = (name: string): { readonly get: () => Expression; readonly set: (value: Expression) => Expression } => {
    module.addGlobal(own(name), i32, true, c(0))
    return { get: () => module.global.get(own(name), i32), set: value => module.global.set(own(name), value) }
  }
  /** Depth units used in the running chunk. */
  const depth = global('depth')
  /** Chunks on the engine's stack; chunks in all (the innermost one's record); the first free byte for frames; the call to make. */
  const live = global('live'), top = global('top'), free = global('free'), entry = global('entry')
  const outOfFrames = global('out_of_frames')
  const add = (value: Expression, by: number): Expression => module.i32.add(value, c(by))
  const local = (index: number, type: Type = i32): Expression => module.local.get(index, type)
  const block = (children: Expression[], type: Type = none): Expression => module.block(null, children, type)

  // --- Two copies. Both ask on entry whether there is room. Calls stay as they are, but the second copy calls second copies,
  // and by the table's upper half, which holds them in the same order.
  const copy = (name: string): string => own(`deep:${name}`)
  /** Imports for the moment, so that Asyncify stops at them: a call from outside, one past the shallow part, one from a full chunk. */
  const outside = (id: number): string => own(`outside:${id}`), beyond = (id: number): string => own(`beyond:${id}`), full = (id: number): string => own(`full:${id}`)
  deep.forEach((name, id) => {
    const { params, results, vars, body } = functions.get(name)!
    for (const gate of [outside, beyond, full]) module.addFunctionImport(gate(id), own('gates'), gate(id), params, results)
    module.addFunction(copy(name), params, results, vars, module.copyExpression(body))
  })
  const idOf = new Map(deep.map((name, id) => [name, id]))
  let half = 0
  if ([...bySignature.values()].some(group => [...group].some(name => isDeep.has(name)))) {
    if (module.getNumTables() !== 1) reject('tables')
    const table = module.getTableByIndex(0), info = binaryen.getTableInfo(table)
    half = info.initial
    const segments = Array.from({ length: module.getNumElementSegments() }, (_, i) => binaryen.getElementSegmentInfo(module.getElementSegmentByIndex(i)))
    api('TableSetInitial', table, 2 * half)
    api('TableSetMax', table, 2 * half)
    segments.forEach((segment, i) => {
      const offset = binaryen.getExpressionInfo(segment.offset)
      if (offset.id !== binaryen.ConstId) reject('table_offset')
      const names = segment.data.map(name => isDeep.has(name) ? copy(name) : name)
      module.addActiveElementSegment(info.name, own(`segment:${i}`), names, c(half + ((offset as binaryen.ConstInfo).value as number)))
    })
    // An index past the program's own table fails, as it would without the upper half
    module.addFunction(own('index'), i32, i32, [], block([module.if(module.i32.ge_u(local(0), c(half)), module.unreachable()), local(0)], i32))
  }
  const byTable = (call: Expression, info: binaryen.ExpressionInfo, second: boolean): Expression => {
    if (info.id !== binaryen.CallIndirectId || ![...calledByTable(call)].some(name => isDeep.has(name))) return call
    const { target } = info as binaryen.CallIndirectInfo
    api('CallIndirectSetTarget', call, second ? add(target, half) : module.call(own('index'), [target], i32))
    return call
  }
  for (const name of functions.keys()) {
    if (isDeep.has(name)) continue
    change(name, (expression, info) => {
      const id = info.id === binaryen.CallId ? idOf.get((info as binaryen.CallInfo).target) : undefined
      if (id !== undefined) setTarget(expression, outside(id))
      return byTable(expression, info, false)
    })
  }
  const both = deep.flatMap(name => [name, copy(name)])
  both.forEach((name, position) => {
    const id = position >> 1, second = position % 2 === 1, { params, results } = functions.get(deep[id]!)!
    change(name, (expression, info) => {
      if (info.id === binaryen.ReturnId) return module.br(own('return'), undefined, (info as binaryen.ReturnInfo).value || undefined)
      if (second && info.id === binaryen.CallId && isDeep.has((info as binaryen.CallInfo).target)) setTarget(expression, copy((info as binaryen.CallInfo).target))
      return byTable(expression, info, second)
    })
    const fn = module.getFunction(name), weight = WEIGHT + position
    const elsewhere = module.call(second ? full(id) : beyond(id), types(params).map((type, i) => local(i, type)), results)
    const noRoom = module.if(module.i32.ge_u(depth.get(), c(second ? chunkDepth : shallowDepth)),
      results === none ? block([elsewhere, module.return()]) : module.return(elsewhere))
    const body = module.block(own('return'), [binaryen.getFunctionInfo(fn).body], results)
    const enter = depth.set(add(depth.get(), weight)), leave = depth.set(add(depth.get(), -weight))
    if (results === none) api('FunctionSetBody', fn, block([noRoom, enter, body, leave]))
    else {
      const result = api('FunctionAddVar', fn, results)
      api('FunctionSetBody', fn, block([noRoom, enter, module.local.set(result, body), leave, local(result, results)], results))
    }
  })
  for (let i = module.getNumExports() - 1; i >= 0; i--) {
    const { kind, name, value } = binaryen.getExportInfo(module.getExportByIndex(i))
    const id = kind === binaryen.ExternalFunction ? idOf.get(value) : undefined
    if (id === undefined) continue
    module.removeExport(name)
    module.addFunctionExport(outside(id), name)
  }

  // --- Asyncify gives the second copies the code that saves and restores a frame. It takes every function apart, so
  // the others' bodies are put aside meanwhile.
  binaryen.setPassArgument('asyncify-imports', `${own('gates')}.${own('full')}*`)
  binaryen.setPassArgument('asyncify-onlylist', deep.map(copy).join(','))
  binaryen.setPassArgument('asyncify-in-secondary-memory', '1')
  binaryen.setPassArgument('asyncify-secondary-memory-size', String(frameBytes / PAGE))
  const aside = [...functions.keys()].map(name => {
    const fn = module.getFunction(name), { body } = binaryen.getFunctionInfo(fn)
    api('FunctionSetBody', fn, module.unreachable())
    return [fn, body] as const
  })
  module.runPasses(['asyncify'])
  for (const [fn, body] of aside) api('FunctionSetBody', fn, body)
  for (const name of ['start_unwind', 'stop_unwind', 'start_rewind', 'stop_rewind', 'get_state']) module.removeExport(`asyncify_${name}`)

  // --- What moves frames. The second memory: a result, the arguments of the call to make, a record of each chunk, the frames.
  const state = (): Expression => module.global.get(STATE, i32), setState = (value: number): Expression => module.global.set(STATE, c(value))
  const RESULT = 0, ARGUMENTS = 8, RECORDS = ARGUMENTS + MAX_ARGUMENTS * 8
  const maxRecords = Math.floor(frameBytes / 1024), FRAMES = RECORDS + maxRecords * RECORD_BYTES
  const load = (type: Type, at: Expression): Expression => {
    switch (type) {
      case i32: return module.i32.load(0, 4, at, MEMORY)
      case i64: return module.i64.load(0, 8, at, MEMORY)
      case f32: return module.f32.load(0, 4, at, MEMORY)
      case f64: return module.f64.load(0, 8, at, MEMORY)
      default: return reject('value_type')
    }
  }
  const store = (type: Type, at: Expression, value: Expression): Expression => {
    switch (type) {
      case i32: return module.i32.store(0, 4, at, value, MEMORY)
      case i64: return module.i64.store(0, 8, at, value, MEMORY)
      case f32: return module.f32.store(0, 4, at, value, MEMORY)
      case f64: return module.f64.store(0, 8, at, value, MEMORY)
      default: return reject('value_type')
    }
  }
  const zero = (type: Type): Expression => type === i32 ? c(0) : type === i64 ? module.i64.const(0, 0) : type === f32 ? module.f32.const(0) : module.f64.const(0)
  /** A chunk's record: the call it began with, the depth of the chunk it was opened from, its own depth, where its frames begin and end. */
  const FIELD = { entry: 0, from: 4, depth: 8, frames: 12, end: 16 } as const
  const field = (chunk: Expression, name: keyof typeof FIELD): Expression => add(module.i32.mul(chunk, c(RECORD_BYTES)), RECORDS + FIELD[name])
  const get = (chunk: Expression, name: keyof typeof FIELD): Expression => load(i32, field(chunk, name))
  const set = (chunk: Expression, name: keyof typeof FIELD, value: Expression): Expression => store(i32, field(chunk, name), value)
  const run = (chunkEntry: Expression): Expression => module.call(own('run'), [chunkEntry], none)
  const save = (chunk: Expression, at: Expression): Expression => module.call(own('save'), [chunk, at], none)
  const isSaved = (chunk: Expression): Expression => module.call(own('saved'), [chunk], none)
  const stopFull = (): Expression => module.call(own('stop'), [], none)
  const open = (): Expression => module.call(own('open'), [], none)

  module.addGlobalExport(own('out_of_frames'), WASM_OUT_OF_FRAMES_EXPORT)
  module.addFunction(own('stop'), none, none, [], block([outOfFrames.set(c(1)), module.unreachable()]))
  module.addFunction(own('open'), none, none, [], block([
    module.if(module.i32.ge_u(top.get(), c(maxRecords - 1)), stopFull()),
    top.set(add(top.get(), 1)), set(top.get(), 'entry', entry.get()), set(top.get(), 'from', depth.get()),
    depth.set(c(0)), live.set(add(live.get(), 1)),
  ]))
  /** `save(chunk, its depth)`: from here on its functions write their frames and return. */
  module.addFunction(own('save'), binaryen.createType([i32, i32]), none, [], block([
    module.if(module.i32.gt_u(add(free.get(), CHUNK_ROOM), c(frameBytes)), stopFull()),
    set(local(0), 'depth', local(1)), set(local(0), 'frames', free.get()),
    store(i32, free.get(), add(free.get(), 8)), store(i32, add(free.get(), 4), c(frameBytes)),
    module.global.set(DATA, free.get()), setState(SAVING),
  ]))
  const aligned = (at: Expression): Expression => module.i32.and(add(at, 7), c(-8))
  module.addFunction(own('saved'), i32, none, [], block([
    set(local(0), 'end', load(i32, get(local(0), 'frames'))), free.set(aligned(get(local(0), 'end'))), live.set(add(live.get(), -1)),
  ]))
  // A call from a full chunk. With room on the engine's stack it opens the next chunk there. Without, all chunks there are
  // saved, the innermost first, and `base` makes the call.
  module.addFunction(own('nest'), none, none, [i32], block([
    module.if(module.i32.ge_u(live.get(), c(CHUNKS)), block([save(top.get(), depth.get()), module.return()])),
    open(), module.local.set(0, top.get()), run(entry.get()),
    module.if(module.i32.eqz(state()), block([
      depth.set(get(top.get(), 'from')), top.set(add(top.get(), -1)), live.set(add(live.get(), -1)), module.return(),
    ])),
    isSaved(local(0)), save(add(local(0), -1), get(local(0), 'from')),
  ]))
  /** The frames of the chunk `n` further out stay: of two saved together the outer one lies higher. */
  module.addFunction(own('keep'), i32, none, [], module.if(module.i32.gt_u(top.get(), local(0)), block([
    module.local.set(0, aligned(get(module.i32.sub(top.get(), local(0)), 'end'))),
    module.if(module.i32.gt_u(local(0), free.get()), free.set(local(0))),
  ])))
  const keepOuter = Array.from({ length: CHUNKS }, (_, i) => module.call(own('keep'), [c(i + 1)], none))
  // The first call past the shallow part. It ends when that call has returned; until then it makes the calls for which
  // there was no room and brings saved chunks back.
  module.addFunction(own('base'), none, none, [], block([
    free.set(c(FRAMES)), top.set(c(0)), live.set(c(0)), open(), run(entry.get()),
    module.loop('next', block([
      module.if(module.i32.eq(state(), c(SAVING)), block([
        isSaved(add(top.get(), 1 - CHUNKS)), setState(NORMAL), live.set(c(0)), open(), run(entry.get()), module.br('next'),
      ])),
      depth.set(get(top.get(), 'from')), top.set(add(top.get(), -1)), live.set(c(0)),
      module.if(module.i32.eqz(top.get()), module.return()),
      free.set(c(FRAMES)), ...keepOuter,
      live.set(c(1)), module.global.set(DATA, get(top.get(), 'frames')), setState(RESTORING), run(get(top.get(), 'entry')), module.br('next'),
    ])),
  ]))
  const cases = deep.map(name => {
    const { params, results } = functions.get(name)!
    const call = module.call(copy(name), types(params).map((type, i) => load(type, c(ARGUMENTS + i * 8))), results)
    return block([results === none ? call : store(results, c(RESULT), call), module.return()])
  })
  const label = (id: number): string => `case${id}`
  let dispatch = module.switch(cases.map((_, id) => label(id)), label(0), local(0))
  cases.forEach((call, id) => { dispatch = block([module.block(label(id), [dispatch]), call]) })
  module.addFunction(own('run'), i32, none, [], dispatch)
  deep.forEach((name, id) => {
    const { params, results } = functions.get(name)!, kinds = types(params)
    const put = (): Expression[] => [...kinds.map((type, i) => store(type, c(ARGUMENTS + i * 8), local(i, type))), entry.set(c(id))]
    const result = (): Expression => load(results, c(RESULT))
    const giveBack = (): Expression => results === none ? module.return() : module.return(result())
    for (const gate of [outside, beyond, full]) module.removeFunction(gate(id))
    module.addFunction(full(id), params, results, [], block([
      // Back in the innermost frame of a restored chunk: the call it waited for has returned
      module.if(module.i32.eq(state(), c(RESTORING)), block([setState(NORMAL), depth.set(get(top.get(), 'depth')), giveBack()])),
      ...put(), module.call(own('nest'), [], none), module.if(module.i32.eqz(state()), giveBack()),
      results === none ? module.nop() : zero(results),
    ], results))
    module.addFunction(beyond(id), params, results, [], block([...put(), module.call(own('base'), [], none), results === none ? module.nop() : result()], results))
    // What a run that ended in a trap left behind goes here
    module.addFunction(outside(id), params, results, [], block([
      depth.set(c(0)), setState(NORMAL), outOfFrames.set(c(0)), module.call(name, kinds.map((type, i) => local(i, type)), results),
    ], results))
  })

  // --- Clean up one function at a time; its weight is known once its locals are. The last frame of a chunk may reach past its end.
  const heaviest = Math.floor((WASM_MAX_CALL_DEPTH - shallowDepth - CHUNKS * chunkDepth - OTHER_DEPTH) / (CHUNKS + 1))
  both.forEach((name, position) => {
    const fn = module.getFunction(name)
    module.runPassesOnFunction(fn, position % 2 === 1 ? DEEP_CLEANUP : SHALLOW_CLEANUP)
    const { params, vars } = binaryen.getFunctionInfo(fn)
    const weight = 1 + Math.floor((types(params).length + vars.length + METER_LOCALS) / WASM_LOCALS_PER_DEPTH_UNIT)
    if (weight > heaviest) reject('frame_size')
    let placed = 0
    change(name, (expression, info) => {
      if (info.id !== binaryen.ConstId || info.type !== i32) return expression
      const value = (info as binaryen.ConstInfo).value as number
      if (Math.abs(value) !== WEIGHT + position) return expression
      placed++
      return c(Math.sign(value) * weight)
    })
    if (placed === 0) throw new Error('WASM_DEEP_CALLS_WEIGHT')
  })
  return deep.length
}
