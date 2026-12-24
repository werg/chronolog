/** What `browsers.ts` runs in a page. */
import { WASM_FUEL_GLOBAL_EXPORT } from '../../packages/materializer/src/wasm-instrumentation.js'
import { compilePausing } from '../../packages/materializer/src/wasm-pausing.js'
import { PausingRunner } from '../../packages/materializer/src/wasm-pausing-run.fixture.js'

export interface Row { readonly program: string; readonly form: string; readonly ms: number; readonly result: number; readonly fuel: string }

const FUEL = 1n << 50n
const pause = (): Promise<void> => new Promise(resolve => { setTimeout(resolve, 0) })

/** The best of `rounds` runs of each form. `asyncified` and `plain` are the program's bytes, the rest is made here. */
async function measure(program: string, plain: Uint8Array<ArrayBuffer>, asyncified: readonly (readonly [form: string, bytes: Uint8Array<ArrayBuffer>])[], rounds: number): Promise<Row[]> {
  const rows = new Map<string, Row>()
  const put = (form: string, ms: number, e: Record<string, WebAssembly.ExportValue>): void => {
    const fuel = e[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global | undefined
    const row = { program, form, ms, result: new Uint32Array((e['memory'] as WebAssembly.Memory).buffer)[0]!, fuel: fuel === undefined ? '' : String(FUEL - (fuel.value as bigint)) }
    if (ms < (rows.get(form)?.ms ?? Infinity)) rows.set(form, row)
  }
  const options = { memoryMaxBytes: 4 << 16 }, checked = compilePausing(plain, { ...options, pages: 'checked' }), unchecked = compilePausing(plain, options)
  const modules = [['plain', plain] as const, ['metered', checked.canonical as Uint8Array<ArrayBuffer>] as const, ...asyncified].map(([form, bytes]) => ({ form, module: new WebAssembly.Module(bytes) }))
  const all = new PausingRunner(checked, {}, () => true), without = new PausingRunner(unchecked, {}, () => true)
  for (const runner of [all, without]) runner.lazy = false
  let used = 0n
  for (let round = 0; round < rounds; round++) {
    for (const { form, module } of modules) {
      const imports: Record<string, Record<string, WebAssembly.ImportValue>> = {}
      for (const i of WebAssembly.Module.imports(module)) (imports[i.module] ??= {})[i.name] = () => 0
      const e = new WebAssembly.Instance(module, imports).exports as Record<string, WebAssembly.ExportValue>, fuel = e[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global | undefined
      if (fuel !== undefined) fuel.value = FUEL
      const start = performance.now()
      ;(e['run'] as () => void)()
      put(form, performance.now() - start, e)
      await pause()
    }
    for (const [form, runner] of [['pass, page checks', all], ['pass', without]] as const) {
      const start = performance.now(), outcome = runner.start('run', [], FUEL)
      put(form, performance.now() - start, outcome.exports)
      used = FUEL - ((outcome.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value as bigint)
      await pause()
    }
    // Ten slices, each in an instance of its own
    const start = performance.now(), slice = used / 10n
    let outcome = without.start('run', [], FUEL, FUEL - slice)
    while (outcome.status === 'stopped') outcome = without.resume(outcome.state, (outcome.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value as bigint - slice)
    put('pass, in ten slices', performance.now() - start, outcome.exports)
    await pause()
  }
  return [...rows.values()]
}

Object.assign(globalThis, { measure: (program: string, plain: string, asyncified: readonly (readonly [string, string])[], rounds: number) => {
  const bytes = (text: string): Uint8Array<ArrayBuffer> => Uint8Array.from(atob(text), c => c.charCodeAt(0))
  return measure(program, bytes(plain), asyncified.map(([form, b]) => [form, bytes(b)] as const), rounds)
} })
