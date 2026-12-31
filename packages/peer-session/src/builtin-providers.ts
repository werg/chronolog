/**
 * Ready-made providers of heavy builtins (`BuiltinRuntime`, `@chronolog/materializer`), and the
 * device runtime a session uses when the caller gives none. Nothing here loads SQLite or QuickJS
 * until a provider's `load` runs, so passive entrypoints may import it.
 */
import { assertKnownOptions, compileWasm, optionKeys } from '@chronolog/canonical'
import { BuiltinRuntime, type BuiltinLoadContext, type BuiltinProvider, type BuiltinRuntimeOptions } from '@chronolog/materializer/builtin-runtime'
import type { SqliteBuiltinInstantiator } from '@chronolog/materializer/sqlite-builtin'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'

/** The `chronolog:sqlite` id this package's SQLite-CAS build supplies. */
export const SQLITE_PROVIDER_ID: string = DEFAULT_RUNTIME_MANIFEST.builtins['chronolog:sqlite']!

/**
 * Where the SQLite-CAS module comes from:
 * - `{}`: the installed package's own file (Node, Deno, Bun read it from disk; a browser bundle
 *   fetches it next to the glue);
 * - `{ url }`: fetched from `url` (`@chronolog/peer-session/sqlite-cas.wasm` as the bundler emits it),
 *   with byte progress;
 * - `{ module }`: a module compiled already (Cloudflare Workers inject it statically: no fetch);
 * - `{ load }`: the caller compiles it (say, from a module the page compiled while it booted).
 */
export type SqliteProviderSource =
  | { readonly url?: undefined; readonly module?: undefined; readonly load?: undefined; readonly bytes?: () => Promise<Uint8Array | null> }
  | { readonly url: string | URL; readonly fetch?: typeof fetch; readonly bytes?: () => Promise<Uint8Array | null> }
  | { readonly module: WebAssembly.Module; readonly bytes?: () => Promise<Uint8Array | null> }
  | { readonly load: (context: BuiltinLoadContext) => Promise<WebAssembly.Module>; readonly bytes?: () => Promise<Uint8Array | null> }

/** Fetch a WebAssembly module, reporting bytes as they arrive, then compile it. */
export async function fetchWasmModule(
  url: string | URL,
  context: BuiltinLoadContext,
  fetchImpl: typeof fetch = fetch,
  onBytes?: (bytes: Uint8Array) => void,
): Promise<WebAssembly.Module> {
  const init: RequestInit & { priority?: 'high' | 'low' } = { signal: context.signal, priority: context.priority }
  const response = await fetchImpl(url, init)
  if (!response.ok) throw new Error(`BUILTIN_FETCH_FAILED:${response.status}`)
  const length = Number(response.headers.get('content-length'))
  const total = Number.isSafeInteger(length) && length > 0 ? length : null
  context.progress({ phase: 'fetching', loadedBytes: 0, totalBytes: total })
  let bytes: Uint8Array<ArrayBuffer>
  if (response.body === null) {
    bytes = new Uint8Array(await response.arrayBuffer())
  } else {
    const reader = response.body.getReader()
    const chunks: Uint8Array[] = []
    let loaded = 0
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      chunks.push(value)
      loaded += value.byteLength
      context.progress({ loadedBytes: loaded })
    }
    bytes = new Uint8Array(loaded)
    let at = 0
    for (const chunk of chunks) { bytes.set(chunk, at); at += chunk.byteLength }
  }
  onBytes?.(bytes)
  context.progress({ phase: 'compiling', loadedBytes: bytes.byteLength, totalBytes: bytes.byteLength })
  return compileWasm(bytes, 'builtin-provider', { cacheCode: true })
}

/** The `chronolog:sqlite` provider: SQLite-CAS, loaded when a program first needs it (or a hint asks). */
export function sqliteProvider(source: SqliteProviderSource = {}): BuiltinProvider<'chronolog:sqlite'> {
  let cachedBytes: Uint8Array | null = null
  return {
    builtin: 'chronolog:sqlite',
    id: SQLITE_PROVIDER_ID,
    label: 'SQLite',
    async load(context) {
      let wasmModule: WebAssembly.Module | undefined
      if ('module' in source && source.module !== undefined) wasmModule = source.module
      else if ('load' in source && source.load !== undefined) wasmModule = await source.load(context)
      else if ('url' in source && source.url !== undefined) {
        wasmModule = await fetchWasmModule(
          source.url,
          context,
          'fetch' in source && source.fetch !== undefined ? source.fetch : fetch,
          bytes => { cachedBytes = bytes },
        )
      }
      context.progress({ phase: 'compiling' })
      const { createSqliteCasDriver } = await import(/*! @chronolog-lazy */ 'chronolog-db')
      return createSqliteCasDriver(wasmModule === undefined ? {} : { wasmModule })
    },
    async bytes() {
      if (cachedBytes !== null) return cachedBytes
      if (source.bytes !== undefined) {
        const provided = await source.bytes()
        if (provided !== null) cachedBytes = provided
        return provided
      }
      if ('module' in source && source.module !== undefined) return null
      if ('load' in source && source.load !== undefined) return null
      if ('url' in source && source.url !== undefined) {
        const fetchImpl = 'fetch' in source && source.fetch !== undefined ? source.fetch : fetch
        const res = await fetchImpl(source.url)
        if (!res.ok) return null
        cachedBytes = new Uint8Array(await res.arrayBuffer())
        return cachedBytes
      }
      const { ownSqliteWasmBytes } = await import(/*! @chronolog-lazy */ 'chronolog-db')
      return ownSqliteWasmBytes()
    },
  }
}

/** Instantiate a foreign `chronolog:sqlite` WebAssembly module carried in a log's public CAS. */
export const instantiateSqliteBuiltin: SqliteBuiltinInstantiator = async ({ wasmModule, builtinId, shim }) => {
  const { createSqliteCasDriver } = await import(/*! @chronolog-lazy */ 'chronolog-db')
  return createSqliteCasDriver({ wasmModule, builtinId, shim })
}

export interface CreateBuiltinRuntimeOptions extends Omit<BuiltinRuntimeOptions, 'providers'> {
  /** In place of the package's own for the same builtin. SQLite-CAS is there without any, from the installed file: a bound program may need it on every device. */
  readonly providers?: readonly BuiltinProvider[]
}

const CREATE_BUILTIN_RUNTIME_OPTIONS = optionKeys<CreateBuiltinRuntimeOptions>()(['providers', 'prefetch', 'saveData', 'schedule'])

/** A device's heavy-builtin runtime (one per page worker or process is enough; sessions share it). */
export function createBuiltinRuntime(options: CreateBuiltinRuntimeOptions = {}): BuiltinRuntime {
  assertKnownOptions(options, CREATE_BUILTIN_RUNTIME_OPTIONS, 'createBuiltinRuntime')
  const { providers = [] } = options
  return new BuiltinRuntime({ ...options, providers: providers.some(p => p.builtin === 'chronolog:sqlite') ? providers : [sqliteProvider(), ...providers] })
}
