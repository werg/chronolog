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
import { bytesToHex } from './bytes.js'
import { HostFaultError } from './host-fault.js'
import { perfCount } from './perf.js'
import { sha256Sync } from './sync-hash.js'

/** Module bytes past which a synchronous compile counts as `wasm.compile.sync-large` (64 KiB). */
export const WASM_SYNC_COMPILE_LIMIT = 64 * 1024

/** Minimum Wasm module size eligible for persistent `CacheStorage` native code caching (64 KiB). */
export const WASM_CODE_CACHE_MIN_BYTES = 64 * 1024
/** Maximum number of Wasm modules kept in the persistent `CacheStorage` code cache. */
export const WASM_CODE_CACHE_MAX_ENTRIES = 48
/** `CacheStorage` bucket holding Wasm modules compiled via `WebAssembly.compileStreaming`. */
export const WASM_CODE_CACHE_NAME = 'chronolog-wasm-code-v1'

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
let codeCacheEnabled = true
let openedStorage: CacheStorage | null = null
let openedCachePromise: Promise<Cache | null> | null = null

/**
 * Tests: compile every module synchronously (`compileWasm` compiles on this thread, and no caller
 * stops a run to compile ahead), to compare outcomes, fuel
 * and receipts with the async path. Off by default.
 */
export function setSyncWasmCompiles(on: boolean): void { syncOnly = on }

/**
 * Enable or disable the persistent browser `CacheStorage` + `WebAssembly.compileStreaming` native
 * code cache used by `compileWasm` for modules `>= WASM_CODE_CACHE_MIN_BYTES`. Enabled by default.
 */
export function setWasmCodeCacheEnabled(enabled: boolean): void { codeCacheEnabled = enabled }

/** Clear the persistent `CacheStorage` Wasm native code cache (no-op when `CacheStorage` is absent). */
export async function clearWasmCodeCache(): Promise<void> {
  openedStorage = null
  openedCachePromise = null
  try {
    const storage = (globalThis as { readonly caches?: CacheStorage }).caches
    if (storage !== undefined && typeof storage.delete === 'function') {
      await storage.delete(WASM_CODE_CACHE_NAME)
    }
  } catch {
    // Opaque-origin SecurityError or unavailable CacheStorage
  }
}

function openWasmCodeCache(): Promise<Cache | null> | null {
  let storage: CacheStorage | undefined
  try {
    storage = (globalThis as { readonly caches?: CacheStorage }).caches
  } catch {
    return null
  }
  if (storage === undefined || typeof storage.open !== 'function') return null
  if (openedStorage !== storage || openedCachePromise === null) {
    openedStorage = storage
    const current = Promise.resolve()
      .then(() => storage.open(WASM_CODE_CACHE_NAME))
      .catch(() => {
        if (openedCachePromise === current) openedCachePromise = null
        return null
      })
    openedCachePromise = current
  }
  return openedCachePromise
}

async function storeInWasmCodeCache(cache: Cache, url: string, bytes: WasmBytes): Promise<void> {
  try {
    const response = new Response(bytes.slice(), {
      headers: { 'Content-Type': 'application/wasm' },
    })
    await cache.put(url, response)
    if (typeof cache.keys === 'function') {
      const keys = await cache.keys()
      if (keys.length > WASM_CODE_CACHE_MAX_ENTRIES) {
        const excess = keys.length - WASM_CODE_CACHE_MAX_ENTRIES
        for (let i = 0; i < excess; i++) {
          const oldest = keys[i]
          if (oldest !== undefined) await cache.delete(oldest)
        }
      }
    }
  } catch {
    // QuotaExceededError, opaque-origin SecurityError, or unavailable CacheStorage
  }
}

async function compileWasmWithCodeCache(cache: Cache, bytes: Uint8Array): Promise<WebAssembly.Module> {
  const cacheUrl = `https://chronolog-wasm.invalid/${bytesToHex(sha256Sync(bytes))}.wasm`
  let cached: Response | undefined
  try {
    cached = await cache.match(cacheUrl)
  } catch {
    return WebAssembly.compile(own(bytes))
  }
  if (cached !== undefined) {
    try {
      const module = await WebAssembly.compileStreaming(cached)
      perfCount('wasm.compile.code-cache-hit')
      return module
    } catch {
      try {
        void Promise.resolve(cache.delete(cacheUrl)).catch(() => undefined)
      } catch {
        // Ignore CacheStorage cleanup errors
      }
      return WebAssembly.compile(own(bytes))
    }
  }
  perfCount('wasm.compile.code-cache-miss')
  const owned = own(bytes)
  const module = await WebAssembly.compile(owned)
  void storeInWasmCodeCache(cache, cacheUrl, owned)
  return module
}

/**
 * Whether a caller that can stop and compile asynchronously before going on (a run that restarts
 * after a missing CAS node) should do so for `bytes` rather than compile them here.
 */
export function compileAsyncFirst(bytes: Uint8Array): boolean {
  return !syncOnly && bytes.byteLength > WASM_SYNC_COMPILE_LIMIT
}

/** Modules that the host brings compiled, by the hex SHA-256 of the bytes each stands for. */
const provided = new Map<string, WebAssembly.Module>()

/**
 * Where a host may compile nothing at run time (a Cloudflare Worker, whose modules are part of its deployment),
 * it gives here what it brings: whoever then asks for one of these bytes to be compiled gets the module. The host answers
 * for what it gives (`prebuildProgram` makes the pairs).
 */
export function provideWasmModules(modules: Readonly<Record<string, WebAssembly.Module>>): void {
  for (const [hash, module] of Object.entries(modules)) provided.set(hash, module)
}
/** Nothing is hashed on a host that brings nothing. */
const providedFor = (bytes: Uint8Array): WebAssembly.Module | undefined =>
  provided.size === 0 ? undefined : provided.get(bytesToHex(sha256Sync(bytes)))

type WasmBytes = Uint8Array<ArrayBuffer>

const own = (bytes: Uint8Array): WasmBytes =>
  bytes.buffer instanceof ArrayBuffer ? bytes as WasmBytes : Uint8Array.from(bytes)

/**
 * Compile `bytes` without blocking this thread. `site` names the caller in the counters
 * (`wasm.compile.async:<site>`). When `options.cacheCode` is true (public built-in runtime modules
 * only — NEVER private-CAS user/WASI modules) and the host has `CacheStorage` +
 * `WebAssembly.compileStreaming`, modules at or above `WASM_CODE_CACHE_MIN_BYTES` are cached by
 * content SHA-256 and compiled from the cached `Response` so engines reuse persisted native
 * compiled code across reloads.
 */
export async function compileWasm(
  bytes: Uint8Array,
  site: string,
  options?: { readonly cacheCode?: boolean },
): Promise<WebAssembly.Module> {
  const brought = providedFor(bytes)
  if (brought !== undefined) return brought
  if (syncOnly) return compileWasmSync(bytes, site)
  wasmCompileCounters.async++
  perfCount('wasm.compile.async')
  perfCount(`wasm.compile.async:${site}`)
  if (
    options?.cacheCode === true
    && codeCacheEnabled
    && bytes.byteLength >= WASM_CODE_CACHE_MIN_BYTES
    && typeof WebAssembly.compileStreaming === 'function'
  ) {
    const cachePromise = openWasmCodeCache()
    if (cachePromise !== null) {
      const cache = await cachePromise
      if (cache !== null) {
        return compileWasmWithCodeCache(cache, bytes)
      }
    }
  }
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
  const brought = providedFor(bytes)
  if (brought !== undefined) return brought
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

/**
 * `instantiateWasm` for a module that this library ships. Nothing that a caller passes in can make it fail, so what fails
 * is the device (`HostFaultError`), whenever its first use comes.
 */
export function instantiateShipped(module: WebAssembly.Module, name: string): WebAssembly.Instance {
  try { return instantiateWasm(module) } catch (cause) { throw new HostFaultError(`${name}: the engine could not instantiate it`, { cause }) }
}

/** `instantiateWasm` through `WebAssembly.instantiate` (for hosts that expect a promise). */
export async function instantiateWasmAsync(module: WebAssembly.Module, imports: WebAssembly.Imports = {}): Promise<WebAssembly.Instance> {
  wasmCompileCounters.instantiations++
  return WebAssembly.instantiate(module, imports)
}

/** Default byte budget for `WasmModuleCache` when no explicit byte limit is provided (64 MiB). */
export const DEFAULT_WASM_MODULE_CACHE_BYTES = 64 * 1024 * 1024

export interface WasmModuleCacheOptions {
  /** Byte budget (static or dynamic getter sharing `keptProgramBytes()`). Default: 64 MiB. */
  readonly maxBytes?: number | (() => number)
  /** Optional upper bound on entry count (default: unbounded, purely byte-budgeted). */
  readonly maxEntries?: number
}

/**
 * A byte-budgeted LRU cache of compiled WebAssembly modules, compiled asynchronously once per key
 * (concurrent callers share the compile) and readable synchronously once ready: a sync caller
 * takes `get(key)`, and only when no async compile finished does it fall back to `compileSync`,
 * which is counted.
 */
export class WasmModuleCache<K = string> {
  readonly #ready = new Map<K, { readonly module: WebAssembly.Module; readonly bytes: number }>()
  readonly #pending = new Map<K, Promise<WebAssembly.Module>>()
  readonly #maxBytes: () => number
  readonly #maxEntries: number | undefined
  readonly #site: string
  #totalBytes = 0

  constructor(site: string, limit?: number | WasmModuleCacheOptions) {
    this.#site = site
    if (typeof limit === 'number') {
      this.#maxEntries = limit
      this.#maxBytes = () => DEFAULT_WASM_MODULE_CACHE_BYTES
    } else {
      const mb = limit?.maxBytes ?? DEFAULT_WASM_MODULE_CACHE_BYTES
      this.#maxBytes = typeof mb === 'function' ? mb : () => mb
      this.#maxEntries = limit?.maxEntries
    }
  }

  get size(): number { return this.#ready.size }
  get totalBytes(): number { return this.#totalBytes }

  get(key: K): WebAssembly.Module | undefined {
    const entry = this.#ready.get(key)
    if (entry !== undefined) {
      this.#ready.delete(key)
      this.#ready.set(key, entry)
      return entry.module
    }
    return undefined
  }

  /** The module for `key`, compiling `bytes()` asynchronously on a miss. */
  compile(key: K, bytes: () => Uint8Array): Promise<WebAssembly.Module> {
    const ready = this.get(key)
    if (ready !== undefined) return Promise.resolve(ready)
    let pending = this.#pending.get(key)
    if (pending === undefined) {
      pending = (async () => {
        const raw = bytes()
        const module = await compileWasm(raw, this.#site)
        return this.#ready.get(key)?.module ?? this.#keep(key, module, raw.byteLength)
      })()
      this.#pending.set(key, pending)
      const done = () => { this.#pending.delete(key) }
      pending.then(done, done)
    }
    return pending
  }

  /** The module for `key`, compiling `bytes()` on this thread on a miss (counted). */
  compileSync(key: K, bytes: () => Uint8Array): WebAssembly.Module {
    const ready = this.get(key)
    if (ready !== undefined) return ready
    const raw = bytes()
    return this.#keep(key, compileWasmSync(raw, this.#site), raw.byteLength)
  }

  delete(key: K): void {
    const entry = this.#ready.get(key)
    if (entry !== undefined) {
      this.#totalBytes -= entry.bytes
      this.#ready.delete(key)
    }
  }

  clear(): void {
    this.#ready.clear()
    this.#totalBytes = 0
  }

  #keep(key: K, module: WebAssembly.Module, byteLength: number): WebAssembly.Module {
    const prev = this.#ready.get(key)
    if (prev !== undefined) {
      this.#totalBytes -= prev.bytes
      this.#ready.delete(key)
    }
    const budget = Math.max(1, this.#maxBytes())
    const cost = Math.max(1, byteLength)
    this.#ready.set(key, { module, bytes: cost })
    this.#totalBytes += cost
    while (
      this.#ready.size > 1 &&
      (this.#totalBytes > budget || (this.#maxEntries !== undefined && this.#ready.size > this.#maxEntries))
    ) {
      const oldestKey = this.#ready.keys().next().value as K
      const oldest = this.#ready.get(oldestKey)!
      this.#ready.delete(oldestKey)
      this.#totalBytes -= oldest.bytes
    }
    return module
  }
}
