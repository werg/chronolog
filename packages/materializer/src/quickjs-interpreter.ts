/**
 * An interpreter of JavaScript reducers as a log carries it (docs/SOVEREIGN_DOMAINS.md §4): one body, named by its hash like any other
 * program. The body is QuickJS's WebAssembly with one more custom section, which holds what else decides a result and isn't in the
 * WebAssembly: the name of the host bridge that it is written for, and the prelude, which every fresh context runs first.
 *
 * The bridge is what stays with a device. `DEFAULT_RUNTIME_MANIFEST.js` names it, and a new name is due whenever one of these changes:
 * - the functions that the WebAssembly imports and exports (`IMPORTS`, `EXPORTS`), what they are called with and what they mean;
 * - what the prelude answers with (`DETERMINISM_PRELUDE`), and the messages of JSON views (`vm-json-bridge.ts`);
 * - what a tick of the interrupt handler costs, when the heap is measured and how (setting the memory limit collects first), and the stack
 *   sizes (`quickjs-sandbox.ts`), and the memory that an instance begins with (`QUICKJS_MEMORY`).
 * The shims of `chronolog:` modules are no part of it: a binding names each by its own id (`builtins`).
 *
 * Everything that makes a body no interpreter is decided here, from its bytes, so every device refuses the same ones. Only a device that
 * gets an interpreter other than its own loads this file.
 */
import type { QuickJSWASMModule } from 'quickjs-emscripten-core'
import { compileWasm, decodeUtf8, instantiateWasm, perfCount, utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import { hostFaultOf } from './cas-fault-guard.js'
import { newInstance, ownWasm, QUICKJS_MEMORY, type QuickJsEngine } from './quickjs-engine.js'
import { DETERMINISM_PRELUDE } from './quickjs-prelude.js'
import { HostFaultError, isHostStackOverflow, UnsupportedReducerRuntimeError } from './sandbox-errors.js'
import { assertWasmCompilable } from './wasm-compile-budget.js'
import { instrumentWasmModule, isWasmStateGlobal, PROCESS_MAX_CALL_DEPTH } from './wasm-instrumentation.js'
import { WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WasmModuleRejectedError, WasmReader } from './wasm-reader.js'

/** The custom section of an interpreter's body: the bridge's name, a line break, the prelude. */
export const INTERPRETER_SECTION = 'chronolog.interpreter'
const BRIDGE_NAME = /^quickjs-bridge@[1-9][0-9]{0,8}$/u

/** The module name that Emscripten's glue gives all imports, and the memory's among them (`QUICKJS_MEMORY`). */
const IMPORT_MODULE = 'a', MEMORY = 'a'
/** `name=parameters:results`, with i for i32, j for i64 and d for f64. The names are those of the glue (`../wasm/quickjs.mjs`). */
const IMPORTS = 'b=iiii: c=iiii:i d=i:i e=ii:i f=ii:i g=iiii:i h=iii:i i=i:i j=id:i k=i:i l=: m=ji: n=iiii: o=ijii:i p=:d q=iji:i r=: s=i: t=iiiii:i u=ii:'
const EXPORTS = 'v=: w=i:i x=ii:i y=i:i z=ii: A=ii:i B=i:i C=:i D=:i E=ii: F=:i G=:i H=:i I=:i J=ii:i K=i:i L=:i M=i: N=i: O=ii:i P=i: Q=ii: R=ii: S=ii: '
  + 'T=ii: U=ii:i V=i:i W=ii:i X=i:i Y=iii:i Z=id:i _=ii:d $=ii:i aa=ii:i ba=ii:i ca=ii:i da=iii:i ea=ii:i fa=ii:i ga=i:i ha=iii:i ia=iii:i ja=iii:i '
  + 'ka=iiii: la=iiiiiiiii: ma=iiiii:i na=iiiii:i oa=ii:i pa=ii:i qa=iiiiii:i ra=ii:i sa=ii:i ta=iii:i ua=iiii:i va=i:i wa=ii:i xa=ii:i ya=ii:i za=i: '
  + 'Aa=i:i Ba=ii: Ca=:i Da=:i Ea=iiiii:i Fa=ii:i Ga=i: Ha=i: Ia=ii: Ja=i: Ka=ii:i La=ii:i Ma=id: Na=i: Oa=i:i Pa=:i'
const table = (text: string): ReadonlyMap<string, string> => new Map(text.split(' ').map(entry => entry.split('=') as [string, string]))

/** What an interpreter may run between two of its interrupt polls, and to start. QuickJS polls after some thousand instructions; only one that doesn't ends here. */
const INSTRUCTIONS_BETWEEN_POLLS = 1n << 34n
const INSTRUCTIONS_TO_START = 1n << 30n

const leb = (n: number): number[] => n < 128 ? [n] : [(n & 127) | 128, ...leb(n >>> 7)]

/**
 * The body of the interpreter that `wasm` (QuickJS, without a section of that name) makes with `prelude`, for the bridge that `bridge` names.
 * For whoever builds one outside: the log takes it by its hash (`programRef`).
 */
export function interpreterBody(wasm: Uint8Array, prelude: string = DETERMINISM_PRELUDE, bridge: string = DEFAULT_RUNTIME_MANIFEST.js): Uint8Array<ArrayBuffer> {
  const name = utf8(INTERPRETER_SECTION), says = utf8(`${bridge}\n${prelude}`), head = [...leb(name.length), ...name]
  const section = [0, ...leb(head.length + says.length), ...head], body = new Uint8Array(wasm.length + section.length + says.length)
  body.set(wasm)
  body.set(section, wasm.length)
  body.set(says, wasm.length + section.length)
  return body
}

/** The body that `QUICKJS_INTERPRETER_REF` names, made of the WebAssembly this version comes with. Null where the host has that only compiled (a Cloudflare Worker), or doesn't serve it. */
export async function ownInterpreterBody(): Promise<Uint8Array<ArrayBuffer> | null> {
  const wasm = await ownWasm(true)
  return wasm === null ? null : interpreterBody(wasm)
}

/**
 * What a body says it is, checked: its prelude. It throws `WasmModuleRejectedError` for what is no interpreter, and
 * `UnsupportedReducerRuntimeError` for one that wants another bridge than this device has. Only a device that has that one can judge the rest.
 */
function readInterpreter(bytes: Uint8Array): { readonly prelude: string } {
  const refuse = (why: string): never => { throw new WasmModuleRejectedError(`interpreter_${why}`) }
  if (bytes.length < 8 || ![0, 0x61, 0x73, 0x6d, 1, 0, 0, 0].every((b, i) => bytes[i] === b)) refuse('not_wasm')
  const r = new WasmReader(bytes), types: string[] = [], functions: number[] = [], given: [string, number][] = [], exported = new Map<string, number>()
  const letters = (): string => Array.from({ length: r.u32() }, () => ({ 0x7f: 'i', 0x7e: 'j', 0x7d: 'f', 0x7c: 'd' })[r.byte()] ?? refuse('type')).join('')
  let says: string | undefined, memories = 0
  r.pos = 8
  while (!r.done) {
    const id = r.byte(), size = r.u32(), end = r.pos + size
    if (end > bytes.length) refuse('section')
    if (id === 0) {
      if (r.name() === INTERPRETER_SECTION) {
        if (says !== undefined || r.pos > end) refuse('section')
        try { says = decodeUtf8(bytes.subarray(r.pos, end)) } catch { refuse('text') }
      }
    } else if (id === 1) {
      for (let n = r.u32(); n > 0; n--) { if (r.byte() !== 0x60) refuse('type'); const params = letters(); types.push(`${params}:${letters()}`) }
    } else if (id === 2) {
      for (let n = r.u32(); n > 0; n--) {
        const from = r.name(), name = r.name(), kind = r.byte()
        if (from !== IMPORT_MODULE || kind !== 0 && kind !== 2) refuse('import')
        if (kind === 0) { const type = r.u32(); functions.push(type); given.push([name, type]); continue }
        if (name !== MEMORY || ++memories > 1 || r.byte() !== 1 || r.u32() !== QUICKJS_MEMORY.initial || r.u32() !== QUICKJS_MEMORY.maximum) refuse('memory')
      }
    } else if (id === 3) {
      for (let n = r.u32(); n > 0; n--) functions.push(r.u32())
    } else if (id === 5) refuse('memory')
    else if (id === 7) {
      for (let n = r.u32(); n > 0; n--) { const name = r.name(), kind = r.byte(), index = r.u32(); if (kind === 0) exported.set(name, index) }
    }
    r.pos = end
  }
  const line = says?.indexOf('\n') ?? -1, bridge = says?.slice(0, line)
  if (says === undefined || line < 0 || !BRIDGE_NAME.test(bridge!)) return refuse('section')
  if (bridge !== DEFAULT_RUNTIME_MANIFEST.js) {
    throw new UnsupportedReducerRuntimeError(`the interpreter is written for ${bridge}`, { js: bridge!, builtins: {} }, { js: DEFAULT_RUNTIME_MANIFEST.js, builtins: {} })
  }
  const imports = table(IMPORTS)
  if (memories !== 1) refuse('memory')
  for (const [name, type] of given) if (types[type] === undefined || imports.get(name) !== types[type]) refuse('import')
  for (const [name, type] of table(EXPORTS)) if (types[functions[exported.get(name) ?? -1] ?? -1] !== type) refuse('export')
  return { prelude: says.slice(line + 1) }
}

/** `bytes` checked, metered like every program that a device wasn't built with, and compiled. */
async function compileInterpreter(ref: string, bytes: Uint8Array): Promise<{ readonly prelude: string; readonly module: WebAssembly.Module }> {
  const { prelude } = readInterpreter(bytes)
  const metered = instrumentWasmModule(bytes, { interpreter: { instructions: INSTRUCTIONS_TO_START }, maxCallDepth: PROCESS_MAX_CALL_DEPTH }).bytes
  assertWasmCompilable(metered)
  // It is valid and within every limit: that it doesn't compile is this device's failure
  try { return { prelude, module: await compileWasm(metered, 'interpreter') } } catch (cause) { throw new HostFaultError(`interpreter ${ref} did not compile`, { cause }) }
}

/** What an instance may still run, and how it ended, if it did (`watched`). */
interface Watch {
  readonly left: WebAssembly.Global
  readonly stack: WebAssembly.Global
  readonly depth: WebAssembly.Global
  ended: { readonly err: unknown; readonly stuck: boolean } | null
}

/** The build that the body `bytes` of `ref` is. It throws `WasmModuleRejectedError` for what is no interpreter. QuickJS never ends its run itself, so a build that does is none either. */
export async function startInterpreter(ref: string, bytes: Uint8Array): Promise<QuickJsEngine> {
  const { module, prelude } = await compileInterpreter(ref, bytes)
  perfCount('programs.loads')
  const of = new WeakMap<QuickJSWASMModule, Watch>()
  const create = async (): Promise<QuickJSWASMModule> => {
    let watch: Watch | undefined
    const qjs = await newInstance({ emscriptenModule: {
      instantiateWasm: (imports: WebAssembly.Imports, done: (instance: WebAssembly.Instance) => void) => {
        const instance = instantiateWasm(module, { a: still(imports['a']!, () => {
          if (watch!.ended !== null) return false
          watch!.left.value = INSTRUCTIONS_BETWEEN_POLLS
          return true
        }) })
        watch = { left: instance.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global, stack: instance.exports[Object.keys(instance.exports).find(isWasmStateGlobal)!] as WebAssembly.Global, depth: instance.exports[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global, ended: null }
        const exports = watched(instance.exports, watch)
        done({ exports })
        return exports
      },
    } })
    of.set(qjs, watch!)
    return qjs
  }
  const engine: QuickJsEngine = { create, prelude, watch: {
    begin: qjs => { of.get(qjs)!.left.value = INSTRUCTIONS_BETWEEN_POLLS },
    broke: qjs => { const { ended } = of.get(qjs)!; return ended === null ? null : ended.stuck ? 'stuck' : 'stopped' },
    stack: qjs => { const { ended, stack, depth } = of.get(qjs)!; return ended !== null || depth.value !== 0 ? -1 : stack.value as number },
  } }
  if (!await starts(engine)) throw new WasmModuleRejectedError('interpreter_start')
  return engine
}

/**
 * The exports of an instance, which stays ended once a call of one trapped. The glue takes what a call from under a function of the host
 * throws for that function's error, and QuickJS would run on over the frames that were lost: so every call that is still open, and every
 * later one, ends with it as well.
 */
function watched(exports: WebAssembly.Exports, watch: Watch): WebAssembly.Exports {
  return Object.fromEntries(Object.entries(exports).map(([name, value]) => [name, typeof value !== 'function' ? value : (...args: unknown[]): unknown => {
    let result: unknown
    if (watch.ended === null) try { result = (value as (...args: unknown[]) => unknown)(...args) } catch (err) {
      if (!(err instanceof WebAssembly.RuntimeError || (err as { readonly name?: unknown } | null)?.name === 'ExitStatus') || isHostStackOverflow(err) || hostFaultOf(err) !== null) throw err
      watch.ended ??= { err, stuck: watch.left.value as bigint < 0n }
    }
    // Read again: a call within this one may have ended it
    const { ended } = watch
    if (ended !== null) throw ended.err
    return result
  }]))
}

/**
 * The imports of the glue, as a build gets them that this device wasn't built with: whatever would tell it about the device (clock, time
 * zone, environment, files) answers the same everywhere, and it may go on for as long as before each time it asks whether to stop, unless it ended.
 */
function still(imports: WebAssembly.ModuleImports, polled: () => boolean): WebAssembly.ModuleImports {
  const memory = () => new DataView((imports['a'] as WebAssembly.Memory).buffer), poll = imports['i'] as (runtime: number) => number
  const zero = (at: number, bytes: number) => { for (let i = 0; i < bytes; i++) memory().setUint8((at >>> 0) + i, 0) }
  return {
    ...imports,
    i: (runtime: number) => polled() ? poll(runtime) : 1,
    p: () => 0,
    q: (_clock: number, _precision: bigint, out: number) => { zero(out, 8); return 0 },
    m: (_time: bigint, out: number) => { zero(out, 44) },
    n: (offset: number, daylight: number, standard: number, summer: number) => { zero(offset, 4); zero(daylight, 4); zero(standard, 1); zero(summer, 1) },
    e: () => 0,
    f: (count: number, size: number) => { zero(count, 4); zero(size, 4); return 0 },
    j: () => 0,
    c: () => 8,
    d: () => 8,
    o: () => 8,
  }
}

/** Whether it starts and its prelude answers as the bridge needs it. The same on every device: a fresh instance, and nothing of a call. */
async function starts(engine: QuickJsEngine): Promise<boolean> {
  try {
    const runtime = (await engine.create()).newRuntime(), context = runtime.newContext()
    const answer = context.evalCode(engine.prelude, '__prelude__.js')
    let ok = answer.error === undefined
    if (answer.error === undefined) for (let i = 0; i < 9; i++) ok &&= ['object', 'function'].includes(context.getProp(answer.value, i).consume(h => context.typeof(h)))
    ;(answer.error ?? answer.value).dispose()
    context.dispose()
    runtime.dispose()
    return ok
  } catch (err) {
    const fault = hostFaultOf(err)
    if (fault !== null) throw fault
    if (isHostStackOverflow(err)) throw new HostFaultError('interpreter: the stack of this device ended', { cause: err })
    return false
  }
}
