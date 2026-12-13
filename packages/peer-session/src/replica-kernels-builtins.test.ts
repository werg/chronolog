import { describe, expect, it } from 'vitest'
import { readFile } from 'node:fs/promises'
import { inProcessReducerHost, type ReducerHost } from '@chronolog/materializer'
import { createBuiltinRuntime, sqliteProvider } from './builtin-providers.js'
import { createLogGenesis } from './genesis.js'
import { ReplicaKernels } from './replica-kernels.js'
import { openApplicationDevice } from './device.js'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'

const sqliteWasm = () => readFile(new URL('../../sqlite-cas/wasm/sqlite-cas.wasm', import.meta.url))

describe('replica kernels and the builtin runtime', () => {
  it('hand a reducer worker host the compiled module the provider loaded (one download, one compile)', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({ creator: { publicKey: device.identity.publicKey }, privateLog: false })
    const forwarded: (WebAssembly.Module | undefined)[] = []
    const host: ReducerHost = { ...inProcessReducerHost, useSqliteWasm: module => { forwarded.push(module) } }
    let compiles = 0
    // Cloudflare Workers inject the module statically; here it is compiled once by the provider
    const module = await WebAssembly.compile(await sqliteWasm())
    const builtins = createBuiltinRuntime({ providers: [sqliteProvider({ load: async () => { compiles++; return module } })] })
    const kernels = new ReplicaKernels({
      genesisBytes: created.genesisBytes, privateLog: false, blindHostMode: false, cas: new ContentAddressedStore({ store: new MemoryBytesStore() }),
      sandboxOptions: { reducerHost: host }, builtins, onReplace: () => {},
    })
    try {
      const [a, b] = await Promise.all([kernels.loadSqlite(), kernels.loadSqlite()])
      expect(a).toBe(b)
      expect(compiles).toBe(1)
      expect(forwarded).toEqual([module])
      expect(a.wasmModule).toBe(module)
    } finally { kernels.dispose() }
  })

  it('a pre-injected module (workerd) is wrapped without any fetch', async () => {
    const module = await WebAssembly.compile(await sqliteWasm())
    const builtins = createBuiltinRuntime({ providers: [sqliteProvider({ module })] })
    const realFetch = globalThis.fetch
    globalThis.fetch = () => { throw new Error('no fetch on workerd') }
    try {
      const driver = await builtins.load('chronolog:sqlite')
      expect(driver.wasmModule).toBe(module)
    } finally { globalThis.fetch = realFetch }
  })

  it('a URL source reports bytes as they arrive, then compiles', async () => {
    const bytes = await sqliteWasm()
    const builtins = createBuiltinRuntime({ providers: [sqliteProvider({ url: 'https://example.test/sqlite-cas.wasm', fetch: async () => new Response(new Blob([bytes]).stream(), { headers: { 'content-length': String(bytes.byteLength) } }) })] })
    const seen: number[] = []
    builtins.subscribe(states => { if (states[0]!.phase === 'fetching') seen.push(states[0]!.loadedBytes) })
    await builtins.load('chronolog:sqlite')
    expect(seen.at(-1)).toBe(bytes.byteLength)
    expect(builtins.progress('chronolog:sqlite')).toMatchObject({ phase: 'ready', loadedBytes: bytes.byteLength, totalBytes: bytes.byteLength })
  })

})
