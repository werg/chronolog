/**
 * The one place WebAssembly modules are compiled and instantiated (docs/KERNEL_WORKER.md, "Compiling
 * WebAssembly"). A synchronous compile blocks its thread for the whole compile: on a session thread
 * (a browser tab's page, a Node process's main loop) a large module is a visible stall, and a
 * browser's main thread refuses one past its own limit. So:
 *
 * - `compileWasm` compiles asynchronously; concurrent callers of the same bytes share one compile.
 * - `compileWasmSync` stays for code that must answer synchronously (a host function of a running
 *   guest). It is counted, and a module past `WASM_SYNC_COMPILE_LIMIT` is counted again under
 *   `wasm.compile.sync-large`: the paths with an async boundary compile ahead there, so in normal
 *   operation that counter stays at zero (the parity tests check it).
 * - `instantiateWasm` instantiates a compiled module (cheap: no compile happens there).
 *
 * The lint rule `no-restricted-syntax` refuses `new WebAssembly.Module`, `new WebAssembly.Instance`,
 * `WebAssembly.compile` and `WebAssembly.instantiate` anywhere else outside tests and fixtures.
 * Compiling is deterministic: the same bytes give a module with the same behaviour however they
 * were compiled, so nothing here changes an outcome, a fuel count or a receipt.
 */
import { perfCount } from './perf.js'

/** Module bytes past which a synchronous compile counts as `wasm.compile.sync-large` (64 KiB). */
export const WASM_SYNC_COMPILE_LIMIT = 64 * 1024

/** Process-wide counts (`resetWasmCompileCounters` in tests); also in `perfCounters()`. */
export const wasmCompileCounters = {
  async: 0,
  sync: 0,
  /** Synchronous compiles of modules past `WASM_SYNC_COMPILE_LIMIT`. */
  syncLarge: 0,
  instantiations: 0,
}

export function resetWasmCompileCounters(): void {
  for (const key of Object.keys(wasmCompileCounters) as (keyof typeof wasmCompileCounters)[]) wasmCompileCounters[key] = 0
}

let syncOnly = false

/**
 * Tests: compile every module synchronously, as before async compiles existed (`compileWasm`
 * compiles on this thread, and no caller stops a run to compile ahead), to compare outcomes, fuel
 * and receipts with the async path. Off by default.
 */
export function setSyncWasmCompiles(on: boolean): void { syncOnly = on }

/**
 * Whether a caller that can stop and compile asynchronously before going on (a run that restarts
 * after a missing CAS node) should do so for `bytes` rather than compile them here.
 */
export function compileAsyncFirst(bytes: Uint8Array): boolean {
  return !syncOnly && bytes.byteLength > WASM_SYNC_COMPILE_LIMIT
}

type WasmBytes = Uint8Array<ArrayBuffer>

const own = (bytes: Uint8Array): WasmBytes =>
  bytes.buffer instanceof ArrayBuffer ? bytes as WasmBytes : Uint8Array.from(bytes)

/**
 * Compile `bytes` without blocking this thread. `site` names the caller in the counters
 * (`wasm.compile.async:<site>`).
 */
export async function compileWasm(bytes: Uint8Array, site: string): Promise<WebAssembly.Module> {
  if (syncOnly) return compileWasmSync(bytes, site)
  wasmCompileCounters.async++
  perfCount('wasm.compile.async')
  perfCount(`wasm.compile.async:${site}`)
  return WebAssembly.compile(own(bytes))
}

/**
 * Compile a `Response` stream (`application/wasm`) via `WebAssembly.compileStreaming` when
 * available, falling back to `compileWasm` on buffered bytes (or under `syncOnly` parity tests).
 */
export async function compileWasmStreaming(response: Response, site: string): Promise<WebAssembly.Module> {
  if (!syncOnly && typeof WebAssembly.compileStreaming === 'function') {
    wasmCompileCounters.async++
    perfCount('wasm.compile.async')
    perfCount('wasm.compile.streaming')
    perfCount(`wasm.compile.async:${site}`)
    return WebAssembly.compileStreaming(response)
  }
  const bytes = new Uint8Array(await response.arrayBuffer())
  return compileWasm(bytes, site)
}

/**
 * Compile `bytes` on this thread, for a caller that must answer synchronously. Counted; past
 * `WASM_SYNC_COMPILE_LIMIT` also as `wasm.compile.sync-large` (and `:<site>`).
 */
export function compileWasmSync(bytes: Uint8Array, site: string): WebAssembly.Module {
  wasmCompileCounters.sync++
  perfCount('wasm.compile.sync')
  if (bytes.byteLength > WASM_SYNC_COMPILE_LIMIT) {
    wasmCompileCounters.syncLarge++
    perfCount('wasm.compile.sync-large')
    perfCount(`wasm.compile.sync-large:${site}`)
  }
  return new WebAssembly.Module(own(bytes))
}

/** Instantiate a compiled module (no compile: cheap on any thread). */
export function instantiateWasm(module: WebAssembly.Module, imports: WebAssembly.Imports = {}): WebAssembly.Instance {
  wasmCompileCounters.instantiations++
  return new WebAssembly.Instance(module, imports)
}

/** `instantiateWasm` through `WebAssembly.instantiate` (for hosts that expect a promise). */
export async function instantiateWasmAsync(module: WebAssembly.Module, imports: WebAssembly.Imports = {}): Promise<WebAssembly.Instance> {
  wasmCompileCounters.instantiations++
  return WebAssembly.instantiate(module, imports)
}

/**
 * A cache of modules by key, compiled asynchronously once per key (concurrent callers share the
 * compile) and readable synchronously once ready: a sync caller takes `get(key)`, and only when no
 * async compile finished does it fall back to `compileSync`, which is counted.
 */
export class WasmModuleCache<K = string> {
  readonly #ready = new Map<K, WebAssembly.Module>()
  readonly #pending = new Map<K, Promise<WebAssembly.Module>>()
  readonly #max: number
  readonly #site: string

  constructor(site: string, max = 64) {
    this.#site = site
    this.#max = max
  }

  get size(): number { return this.#ready.size }

  get(key: K): WebAssembly.Module | undefined {
    const module = this.#ready.get(key)
    if (module !== undefined) {
      this.#ready.delete(key)
      this.#ready.set(key, module)
    }
    return module
  }

  /** The module for `key`, compiling `bytes()` asynchronously on a miss. */
  compile(key: K, bytes: () => Uint8Array): Promise<WebAssembly.Module> {
    const ready = this.get(key)
    if (ready !== undefined) return Promise.resolve(ready)
    let pending = this.#pending.get(key)
    if (pending === undefined) {
      pending = (async () => {
        const module = await compileWasm(bytes(), this.#site)
        return this.#ready.get(key) ?? this.#keep(key, module)
      })()
      this.#pending.set(key, pending)
      const done = () => { this.#pending.delete(key) }
      pending.then(done, done)
    }
    return pending
  }

  /** The module for `key`, compiling `bytes()` on this thread on a miss (counted). */
  compileSync(key: K, bytes: () => Uint8Array): WebAssembly.Module {
    return this.get(key) ?? this.#keep(key, compileWasmSync(bytes(), this.#site))
  }

  delete(key: K): void { this.#ready.delete(key) }

  clear(): void { this.#ready.clear() }

  #keep(key: K, module: WebAssembly.Module): WebAssembly.Module {
    if (this.#ready.size >= this.#max) this.#ready.delete(this.#ready.keys().next().value as K)
    this.#ready.set(key, module)
    return module
  }
}
