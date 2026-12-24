/**
 * What the pausing pass (docs/OWN_PAUSING.md) costs, on the programs of `checks.mjs` and `resume.mjs`: plain, metered as
 * now, metered and made pausable by Asyncify as now, and by the pass, also stopped after a third and resumed.
 *   npx tsx bench/pausing/pass.ts [part of a name]        npx tsx bench/pausing/pass.ts [today] file.wasm ...   sizes and the time to compile
 */
import { readFileSync } from 'node:fs'
import { assemble } from '../../packages/materializer/src/wasm-deep-calls-test-programs.js'
import { compileWasmContinuation, compileWasmContinuationSync, loadWasmContinuationCompiler } from '../../packages/materializer/src/wasm-continuation-compiler.js'
import { isDynamicMain } from '../../packages/materializer/src/wasm-dynamic-linking.js'
import { lowerWasmExceptions } from '../../packages/materializer/src/wasm-exception-lowering.js'
import { instrumentWasmModule, WASM_FUEL_GLOBAL_EXPORT, WasmReader } from '../../packages/materializer/src/wasm-instrumentation.js'
import { compilePausing } from '../../packages/materializer/src/wasm-pausing.js'
import { PausingRunner } from '../../packages/materializer/src/wasm-pausing-run.fixture.js'

const PAGES = 4, OPTIONS = { memoryMaxBytes: PAGES << 16 }, FUEL = 1n << 50n
const loop = (rounds: number, body: string, locals = ''): string => `(func (export "run") (local $i i32) (local $s i32) (local $a i32) ${locals}
  (loop $l ${body} (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${rounds})))) (i32.store (i32.const 0) (local.get $s)))`
const ADDRESS = '(local.set $a (i32.and (i32.mul (local.get $i) (i32.const 68)) (i32.const 262140)))'
const ADD = '(i32.store (local.get $a) (i32.add (i32.load (local.get $a)) (local.get $i)))'
const PROGRAMS: Record<string, string> = {
  calls: `(module (memory (export "memory") ${PAGES} ${PAGES}) (func $fib (param i32) (result i32) (if (result i32) (i32.lt_s (local.get 0) (i32.const 2)) (then (local.get 0))
    (else (i32.add (call $fib (i32.sub (local.get 0) (i32.const 1))) (call $fib (i32.sub (local.get 0) (i32.const 2))))))) (func (export "run") (i32.store (i32.const 0) (call $fib (i32.const 32)))))`,
  loop: `(module (memory (export "memory") ${PAGES} ${PAGES}) ${loop(60_000_000, '(local.set $s (i32.add (i32.mul (local.get $s) (i32.const 31)) (local.get $i)))')})`,
  memory: `(module (memory (export "memory") ${PAGES} ${PAGES}) ${loop(30_000_000, ADDRESS + ADD)})`,
  indirect: `(module (memory (export "memory") ${PAGES} ${PAGES}) (type $op (func (param i32 i32) (result i32))) (table 2 2 funcref) (elem (i32.const 0) $add $xor)
    (func $add (type $op) (i32.add (local.get 0) (i32.const 3))) (func $xor (type $op) (i32.store (i32.const 64) (local.get 0)) (i32.xor (local.get 0) (i32.const 5)))
    ${loop(30_000_000, `${ADDRESS}${ADD}(local.set $s (call_indirect (type $op) (local.get $s) (i32.const 1) (i32.and (local.get $i) (i32.const 1))))`)})`,
}

const time = (f: () => void): number => { const t = performance.now(); f(); return performance.now() - t }
const kib = (n: number): string => `${(n / 1024).toFixed(0)} KiB`

/** The size of the largest function of a module. */
function largest(bytes: Uint8Array): number {
  const r = new WasmReader(bytes)
  r.pos = 8
  while (r.pos < bytes.length) {
    const id = r.byte(), size = r.u32(), end = r.pos + size
    if (id === 10) { let most = 0; for (let n = r.u32(); n > 0; n--) { const body = r.u32(); most = Math.max(most, body); r.pos += body } return most }
    r.pos = end
  }
  return 0
}

/** One line for each form of a program: its size, its largest function, the time to make it and the engine's to load it. `today`: Asyncify's too, which takes minutes and GBs. */
async function sizes(file: string, today: boolean): Promise<void> {
  const raw = new Uint8Array(readFileSync(file)), main = isDynamicMain(raw)
  const options = { memoryMaxBytes: 1 << 30, allowWasiImports: true, allowProcImports: true, allowHttpWait: true, ...(main ? { linking: 'main' as const } : {}) }
  console.log(file.split('/').at(-1))
  const row = (form: string, make: () => Uint8Array): Uint8Array | null => {
    let bytes!: Uint8Array
    try {
      const made = time(() => { bytes = make() }), loaded = time(() => { new WebAssembly.Module(bytes as BufferSource) })
      console.log(' ', form.padEnd(24), kib(bytes.length).padStart(11), ' largest function', kib(largest(bytes)).padStart(10), ' made in', made.toFixed(0).padStart(7), 'ms, loaded in', loaded.toFixed(0).padStart(5), 'ms, most memory so far', (process.resourceUsage().maxRSS / 1024).toFixed(0), 'MiB')
      return bytes
    } catch (error) { console.log(' ', form.padEnd(24), String(error).slice(0, 300)); return null }
  }
  const source = row('plain', () => lowerWasmExceptions(raw, main ? 'main' : 'static'))!
  row('metered', () => instrumentWasmModule(source, options).bytes)
  for (const pages of [undefined, 'checked'] as const) {
    let program: ReturnType<typeof compilePausing> | undefined
    const checked = pages === undefined ? '' : ', page checks'
    row(`pausing${checked}`, () => (program = compilePausing(source, { ...options, ...(pages === undefined ? {} : { pages }) })).bytes)
    if (program !== undefined) row(`  all resumed${checked}`, () => program!.resumeModule().bytes)
  }
  if (!today) return
  await loadWasmContinuationCompiler()
  for (const residency of [false, true]) row(`Asyncify${residency ? ', page checks' : ''}`, () => compileWasmContinuationSync(raw, { maxMemoryBytes: 1 << 30, stackMemoryBytes: 1 << 20, polls: 'io+fuel', residency, allowWasi: true }).bytes)
}

async function measure(name: string, text: string): Promise<void> {
  const bytes = assemble(text), rows = new Map<string, { ms: number; result: number; used: bigint; size: number }>()
  const put = (form: string, ms: number, e: Record<string, WebAssembly.ExportValue>, size: number): void => {
    const fuel = e[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global | undefined
    rows.set(form, { ms: Math.min(ms, rows.get(form)?.ms ?? Infinity), result: new Uint32Array((e['memory'] as WebAssembly.Memory).buffer)[0]!, used: fuel === undefined ? 0n : FUEL - (fuel.value as bigint), size })
  }
  const program = compilePausing(bytes, { ...OPTIONS, pages: 'checked' }), unchecked = compilePausing(bytes, OPTIONS), whole = program.bytes.length, both = whole + program.resumeModule().bytes.length
  const asyncified = await compileWasmContinuation(bytes, { maxMemoryBytes: PAGES << 16, stackMemoryBytes: 65_536, polls: 'io+fuel', residency: true })
  const modules = Object.entries({ plain: bytes, 'metered now': program.canonical, 'with page checks and Asyncify now': asyncified.bytes })
    .map(([form, b]) => ({ form, size: b.length, module: new WebAssembly.Module(b as BufferSource) }))
  const imports = (module: WebAssembly.Module): WebAssembly.Imports => {
    const out: Record<string, Record<string, WebAssembly.ImportValue>> = {}
    for (const i of WebAssembly.Module.imports(module)) (out[i.module] ??= {})[i.name] = () => 0
    return out
  }
  // Made once, like the modules above
  const runner = new PausingRunner(program, {}, () => true), without = new PausingRunner(unchecked, {}, () => true)
  let used = 0n
  for (let round = 0; round < 8; round++) {
    for (const { form, size, module } of modules) {
      const e = new WebAssembly.Instance(module, imports(module)).exports
      const fuel = e[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global | undefined
      if (fuel !== undefined) fuel.value = FUEL
      put(form, time(() => { (e['run'] as () => void)() }), e, size)
    }
    let outcome!: ReturnType<typeof runner.start>
    const ms = time(() => { outcome = runner.start('run', [], FUEL) })
    put('the pass', ms, outcome.exports, whole)
    used = rows.get('the pass')!.used
    put('the pass without page checks', time(() => { outcome = without.start('run', [], FUEL) }), outcome.exports, unchecked.bytes.length)
    const resuming = time(() => {
      outcome = runner.start('run', [], FUEL, FUEL - used / 3n)
      if (outcome.status === 'stopped') outcome = runner.resume(outcome.state)
    })
    put('the pass, stopped after a third and resumed', resuming, outcome.exports, both)
  }
  for (const [form, { ms, result, used: spent, size }] of rows) console.log(name.padEnd(9), form.padEnd(46), ms.toFixed(1).padStart(7), 'ms', String(size).padStart(6), 'bytes  result', result, spent === 0n ? '' : `fuel ${spent}`)
}

const wanted = process.argv.slice(2)
if (wanted.some(w => w.endsWith('.wasm'))) for (const file of wanted.filter(w => w !== 'today')) await sizes(file, wanted.includes('today'))
else for (const [name, text] of Object.entries(PROGRAMS)) if (wanted.length === 0 || wanted.some(w => name.includes(w))) await measure(name, text)
