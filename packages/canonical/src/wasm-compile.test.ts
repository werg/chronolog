import { afterEach, describe, expect, it, vi } from 'vitest'
import { bytesToHex } from './bytes.js'
import { perfCounters, resetPerfCounters } from './perf.js'
import { sha256Sync } from './sync-hash.js'
import {
  clearWasmCodeCache,
  compileWasm,
  compileWasmSync,
  instantiateWasm,
  resetWasmCompileCounters,
  setSyncWasmCompiles,
  setWasmCodeCacheEnabled,
  WASM_CODE_CACHE_MAX_ENTRIES,
  WASM_CODE_CACHE_MIN_BYTES,
  WASM_CODE_CACHE_NAME,
  WASM_SYNC_COMPILE_LIMIT,
  WasmModuleCache,
  wasmCompileCounters,
} from './wasm-compile.js'

// (module (func (export "answer") (result i32) i32.const 42))
const ANSWER = Uint8Array.of(
  0, 97, 115, 109, 1, 0, 0, 0,
  1, 5, 1, 0x60, 0, 1, 0x7f,
  3, 2, 1, 0,
  7, 10, 1, 6, 97, 110, 115, 119, 101, 114, 0, 0,
  10, 6, 1, 4, 0, 0x41, 42, 0x0b,
)

/** `ANSWER` with a custom section padding it to `size` bytes (same behaviour, larger module). */
function padded(size: number): Uint8Array {
  const name = Uint8Array.of(3, 112, 97, 100) // "pad"
  const payload = size - ANSWER.length - 1 - 5 - name.length
  const out = new Uint8Array(size)
  out.set(ANSWER)
  let at = ANSWER.length
  out[at++] = 0
  // A fixed 5-byte LEB128 section size
  let n = payload + name.length
  for (let i = 0; i < 5; i++) { out[at++] = (n & 0x7f) | (i < 4 ? 0x80 : 0); n >>>= 7 }
  out.set(name, at)
  return out
}

const answer = (module: WebAssembly.Module): number => (instantiateWasm(module).exports.answer as () => number)()

/** Build a padded Wasm module with a distinct custom-section byte payload (same `answer() === 42` export, distinct SHA-256). */
function paddedVariant(size: number, seed: number): Uint8Array {
  const bytes = padded(size)
  bytes[bytes.length - 1] = seed & 0xff
  bytes[bytes.length - 2] = (seed >>> 8) & 0xff
  return bytes
}

interface StubCacheBucket {
  readonly store: Map<string, Response>
  readonly cache: Cache
  readonly calls: { match: number; put: number; delete: number; keys: number }
}

function createStubCaches(): {
  readonly caches: CacheStorage
  readonly buckets: Map<string, StubCacheBucket>
  readonly openCalls: string[]
  readonly deleteCalls: string[]
} {
  const buckets = new Map<string, StubCacheBucket>()
  const openCalls: string[] = []
  const deleteCalls: string[] = []
  const getOrCreate = (name: string): StubCacheBucket => {
    let bucket = buckets.get(name)
    if (bucket !== undefined) return bucket
    const store = new Map<string, Response>()
    const calls = { match: 0, put: 0, delete: 0, keys: 0 }
    const keyOf = (req: RequestInfo | URL): string => typeof req === 'string' ? req : req instanceof URL ? req.href : req.url
    const cache = {
      match: async (req: RequestInfo | URL) => {
        calls.match++
        const found = store.get(keyOf(req))
        return found === undefined ? undefined : found.clone()
      },
      put: async (req: RequestInfo | URL, res: Response) => {
        calls.put++
        const key = keyOf(req)
        store.delete(key)
        store.set(key, res.clone())
      },
      delete: async (req: RequestInfo | URL) => {
        calls.delete++
        return store.delete(keyOf(req))
      },
      keys: async () => {
        calls.keys++
        return [...store.keys()].map(url => new Request(url))
      },
    } as unknown as Cache
    bucket = { store, cache, calls }
    buckets.set(name, bucket)
    return bucket
  }
  const caches = {
    open: async (name: string) => {
      openCalls.push(name)
      return getOrCreate(name).cache
    },
    delete: async (name: string) => {
      deleteCalls.push(name)
      return buckets.delete(name)
    },
    has: async (name: string) => buckets.has(name),
    keys: async () => [...buckets.keys()],
    match: async () => undefined,
  } as unknown as CacheStorage
  return { caches, buckets, openCalls, deleteCalls }
}

const origCachesDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'caches')
const origCompileStreaming = WebAssembly.compileStreaming

function restoreGlobals(): void {
  if (origCachesDescriptor === undefined) {
    delete (globalThis as { caches?: CacheStorage }).caches
  } else {
    Object.defineProperty(globalThis, 'caches', origCachesDescriptor)
  }
  Object.defineProperty(WebAssembly, 'compileStreaming', {
    value: origCompileStreaming,
    configurable: true,
    writable: true,
  })
}

const flushMicrotasks = async (): Promise<void> => {
  for (let i = 0; i < 6; i++) await Promise.resolve()
}

afterEach(async () => {
  setSyncWasmCompiles(false)
  setWasmCodeCacheEnabled(true)
  await clearWasmCodeCache()
  restoreGlobals()
  resetWasmCompileCounters()
  resetPerfCounters()
})

describe('wasm-compile: every compile counted, large synchronous compiles apart', () => {
  it('counts async and sync compiles; only a sync compile past the limit is large; the module behaves alike either way', async () => {
    expect(answer(await compileWasm(ANSWER, 'test'))).toBe(42)
    expect(answer(compileWasmSync(ANSWER, 'test'))).toBe(42)
    expect(wasmCompileCounters).toEqual({ async: 1, sync: 1, syncLarge: 0, instantiations: 2 })
    const atLimit = padded(WASM_SYNC_COMPILE_LIMIT)
    const past = padded(WASM_SYNC_COMPILE_LIMIT + 1)
    expect(atLimit.byteLength).toBe(WASM_SYNC_COMPILE_LIMIT)
    expect(answer(compileWasmSync(atLimit, 'test'))).toBe(42)
    expect(wasmCompileCounters.syncLarge).toBe(0)
    expect(answer(compileWasmSync(past, 'test'))).toBe(42)
    expect(answer(await compileWasm(past, 'test'))).toBe(42)
    expect(wasmCompileCounters).toMatchObject({ async: 2, sync: 3, syncLarge: 1 })
    expect(perfCounters()).toMatchObject({ 'wasm.compile.sync-large': 1, 'wasm.compile.sync-large:test': 1, 'wasm.compile.async:test': 2 })
  })

  it('a module cache compiles once per key however many ask, and a sync reader takes the async result without compiling', async () => {
    const cache = new WasmModuleCache('test', 2)
    const big = padded(WASM_SYNC_COMPILE_LIMIT * 2)
    const [a, b] = await Promise.all([cache.compile('k', () => big), cache.compile('k', () => big)])
    expect(a).toBe(b)
    expect(cache.compileSync('k', () => { throw new Error('no compile expected') })).toBe(a)
    expect(wasmCompileCounters).toMatchObject({ async: 1, sync: 0, syncLarge: 0 })
    // A miss on the sync path compiles here, counted
    expect(answer(cache.compileSync('cold', () => big))).toBe(42)
    expect(wasmCompileCounters).toMatchObject({ sync: 1, syncLarge: 1 })
    // Bounded: the least recently used key goes
    await cache.compile('third', () => ANSWER)
    expect(cache.size).toBe(2)
    expect(cache.get('k')).toBeUndefined()
  })

  it('a module cache keeps as many modules as fit its bytes, the least recently used going first', async () => {
    const cache = new WasmModuleCache('test', { maxBytes: 2 * ANSWER.length })
    const a = await cache.compile('a', () => ANSWER)
    cache.compileSync('b', () => ANSWER)
    expect(cache.get('a')).toBe(a)
    cache.compileSync('c', () => ANSWER)
    expect([cache.get('a'), cache.get('b'), cache.size, cache.totalBytes]).toEqual([a, undefined, 2, 2 * ANSWER.length])
    // One larger than all of it is kept alone
    cache.compileSync('large', () => padded(4 * ANSWER.length))
    expect([cache.size, cache.get('a'), cache.get('large')]).toEqual([1, undefined, expect.any(WebAssembly.Module)])
  })
})

describe('wasm-compile: persistent CacheStorage + compileStreaming code cache', () => {
  it('populates CacheStorage on miss and compiles via WebAssembly.compileStreaming on hit', async () => {
    const stub = createStubCaches()
    Object.defineProperty(globalThis, 'caches', { value: stub.caches, configurable: true, writable: true })
    const streamingSpy = vi.fn(async (res: Response | PromiseLike<Response>) => {
      const response = await res
      expect(response.headers.get('Content-Type')).toBe('application/wasm')
      return WebAssembly.compile(await response.arrayBuffer())
    })
    Object.defineProperty(WebAssembly, 'compileStreaming', { value: streamingSpy, configurable: true, writable: true })

    const big = padded(WASM_CODE_CACHE_MIN_BYTES)
    const expectedUrl = `https://chronolog-wasm.invalid/${bytesToHex(sha256Sync(big))}.wasm`

    // First compile: cache miss -> compiles via WebAssembly.compile and populates CacheStorage asynchronously
    expect(answer(await compileWasm(big, 'code-cache', { cacheCode: true }))).toBe(42)
    await flushMicrotasks()
    expect(streamingSpy).toHaveBeenCalledTimes(0)
    expect(stub.openCalls).toEqual([WASM_CODE_CACHE_NAME])
    const bucket = stub.buckets.get(WASM_CODE_CACHE_NAME)!
    expect(bucket.store.has(expectedUrl)).toBe(true)
    expect(perfCounters()).toMatchObject({
      'wasm.compile.async': 1,
      'wasm.compile.async:code-cache': 1,
      'wasm.compile.code-cache-miss': 1,
    })

    // Second compile: cache hit -> compiles via WebAssembly.compileStreaming
    expect(answer(await compileWasm(big, 'code-cache', { cacheCode: true }))).toBe(42)
    expect(streamingSpy).toHaveBeenCalledTimes(1)
    expect(perfCounters()).toMatchObject({
      'wasm.compile.async': 2,
      'wasm.compile.code-cache-miss': 1,
      'wasm.compile.code-cache-hit': 1,
    })

    // clearWasmCodeCache removes the CacheStorage bucket
    await clearWasmCodeCache()
    expect(stub.deleteCalls).toContain(WASM_CODE_CACHE_NAME)
    expect(stub.buckets.size).toBe(0)
  })

  it('stores a module only for a caller that says it is public', async () => {
    const stub = createStubCaches()
    Object.defineProperty(globalThis, 'caches', { value: stub.caches, configurable: true, writable: true })
    Object.defineProperty(WebAssembly, 'compileStreaming', {
      value: async (res: Response | PromiseLike<Response>) => WebAssembly.compile(await (await res).arrayBuffer()), configurable: true, writable: true,
    })
    const big = padded(WASM_CODE_CACHE_MIN_BYTES + 32)
    expect(answer(await compileWasm(big, 'of-a-user'))).toBe(42)
    await flushMicrotasks()
    expect([stub.openCalls, stub.buckets.size]).toEqual([[], 0])
    expect(answer(await compileWasm(big, 'built-in', { cacheCode: true }))).toBe(42)
    await flushMicrotasks()
    expect(stub.buckets.get(WASM_CODE_CACHE_NAME)?.store.size).toBe(1)
  })

  it('deletes a corrupted cache entry and falls back cleanly to WebAssembly.compile', async () => {
    const stub = createStubCaches()
    Object.defineProperty(globalThis, 'caches', { value: stub.caches, configurable: true, writable: true })
    const streamingSpy = vi.fn(async (res: Response | PromiseLike<Response>) => {
      const response = await res
      return WebAssembly.compile(await response.arrayBuffer())
    })
    Object.defineProperty(WebAssembly, 'compileStreaming', { value: streamingSpy, configurable: true, writable: true })

    const big = padded(WASM_CODE_CACHE_MIN_BYTES + 16)
    const cacheUrl = `https://chronolog-wasm.invalid/${bytesToHex(sha256Sync(big))}.wasm`
    const cache = await stub.caches.open(WASM_CODE_CACHE_NAME)
    await cache.put(cacheUrl, new Response(new Uint8Array([0, 1, 2, 3]), { headers: { 'Content-Type': 'application/wasm' } }))

    expect(answer(await compileWasm(big, 'corrupt', { cacheCode: true }))).toBe(42)
    await flushMicrotasks()
    expect(streamingSpy).toHaveBeenCalledTimes(1)
    const bucket = stub.buckets.get(WASM_CODE_CACHE_NAME)!
    expect(bucket.calls.delete).toBe(1)
    expect(bucket.store.has(cacheUrl)).toBe(false)
    expect(perfCounters()['wasm.compile.code-cache-hit']).toBeUndefined()
  })

  it('bypasses CacheStorage for small modules (< 64 KiB), syncOnly, and when disabled', async () => {
    const stub = createStubCaches()
    Object.defineProperty(globalThis, 'caches', { value: stub.caches, configurable: true, writable: true })
    const streamingSpy = vi.fn(async (res: Response | PromiseLike<Response>) => WebAssembly.compile(await (await res).arrayBuffer()))
    Object.defineProperty(WebAssembly, 'compileStreaming', { value: streamingSpy, configurable: true, writable: true })

    // Small module (< WASM_CODE_CACHE_MIN_BYTES)
    const small = padded(WASM_CODE_CACHE_MIN_BYTES - 1)
    expect(answer(await compileWasm(small, 'small', { cacheCode: true }))).toBe(42)
    expect(stub.openCalls).toHaveLength(0)

    // syncOnly bypasses CacheStorage even for large modules
    const big = padded(WASM_CODE_CACHE_MIN_BYTES)
    setSyncWasmCompiles(true)
    expect(answer(await compileWasm(big, 'sync-only', { cacheCode: true }))).toBe(42)
    expect(stub.openCalls).toHaveLength(0)
    expect(wasmCompileCounters.sync).toBe(1)
    setSyncWasmCompiles(false)

    // setWasmCodeCacheEnabled(false) bypasses CacheStorage
    setWasmCodeCacheEnabled(false)
    expect(answer(await compileWasm(big, 'disabled', { cacheCode: true }))).toBe(42)
    expect(stub.openCalls).toHaveLength(0)
    expect(streamingSpy).toHaveBeenCalledTimes(0)
  })

  it('evicts oldest entries beyond WASM_CODE_CACHE_MAX_ENTRIES', async () => {
    const stub = createStubCaches()
    Object.defineProperty(globalThis, 'caches', { value: stub.caches, configurable: true, writable: true })
    Object.defineProperty(WebAssembly, 'compileStreaming', {
      value: async (res: Response | PromiseLike<Response>) => WebAssembly.compile(await (await res).arrayBuffer()),
      configurable: true,
      writable: true,
    })

    const count = WASM_CODE_CACHE_MAX_ENTRIES + 3
    const urls: string[] = []
    for (let i = 0; i < count; i++) {
      const mod = paddedVariant(WASM_CODE_CACHE_MIN_BYTES, i + 1)
      urls.push(`https://chronolog-wasm.invalid/${bytesToHex(sha256Sync(mod))}.wasm`)
      expect(answer(await compileWasm(mod, 'evict', { cacheCode: true }))).toBe(42)
      await flushMicrotasks()
    }
    const bucket = stub.buckets.get(WASM_CODE_CACHE_NAME)!
    expect(bucket.store.size).toBe(WASM_CODE_CACHE_MAX_ENTRIES)
    expect(bucket.store.has(urls[0]!)).toBe(false)
    expect(bucket.store.has(urls[1]!)).toBe(false)
    expect(bucket.store.has(urls[2]!)).toBe(false)
    expect(bucket.store.has(urls[count - 1]!)).toBe(true)
  })

  it('never breaks compileWasm when CacheStorage throws SecurityError, QuotaExceededError, or match errors', async () => {
    const big = padded(WASM_CODE_CACHE_MIN_BYTES)
    Object.defineProperty(WebAssembly, 'compileStreaming', {
      value: async (res: Response | PromiseLike<Response>) => WebAssembly.compile(await (await res).arrayBuffer()),
      configurable: true,
      writable: true,
    })

    // 1. Accessing globalThis.caches throws SecurityError (sandboxed opaque iframe)
    Object.defineProperty(globalThis, 'caches', {
      get() { throw new DOMException('Opaque origin', 'SecurityError') },
      configurable: true,
    })
    expect(answer(await compileWasm(big, 'err-getter', { cacheCode: true }))).toBe(42)
    await expect(clearWasmCodeCache()).resolves.toBeUndefined()

    // 2. caches.open rejects with SecurityError
    Object.defineProperty(globalThis, 'caches', {
      value: { open: async () => { throw new DOMException('Denied', 'SecurityError') } },
      configurable: true,
      writable: true,
    })
    expect(answer(await compileWasm(big, 'err-open', { cacheCode: true }))).toBe(42)

    // 3. cache.match throws
    Object.defineProperty(globalThis, 'caches', {
      value: {
        open: async () => ({
          match: async () => { throw new Error('match failed') },
          put: async () => {},
          delete: async () => false,
          keys: async () => [],
        }),
      },
      configurable: true,
      writable: true,
    })
    expect(answer(await compileWasm(big, 'err-match', { cacheCode: true }))).toBe(42)

    // 4. cache.put rejects with QuotaExceededError
    Object.defineProperty(globalThis, 'caches', {
      value: {
        open: async () => ({
          match: async () => undefined,
          put: async () => { throw new DOMException('Quota exceeded', 'QuotaExceededError') },
          delete: async () => false,
          keys: async () => [],
        }),
      },
      configurable: true,
      writable: true,
    })
    expect(answer(await compileWasm(big, 'err-quota', { cacheCode: true }))).toBe(42)
    await flushMicrotasks()
  })
})
