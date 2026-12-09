import { describe, expect, it } from 'vitest'
import { readFile } from 'node:fs/promises'
import { inProcessReducerHost, type ReducerHost } from '@chronolog/materializer'
import { createBuiltinRuntime, sqliteProvider } from './builtin-providers.js'
import { createLogGenesis } from './genesis.js'
import { ReplicaKernels } from './replica-kernels.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { runEphemeralHostedSession } from './hosted-runner.js'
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

  it('a hosted runner (workerd) replays SQL through a provider over the injected module, loading it once', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({ creator: { publicKey: device.identity.publicKey }, privateLog: false })
    const author = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
    try {
      const bound = await author.updateReducers({
        imports: { 'app/sql': `
          import { openDb } from 'chronolog:sqlite'
          export default {
            reduce(state, tx) {
              const db = openDb(state)
              try {
                db.exec('CREATE TABLE IF NOT EXISTS items (value TEXT NOT NULL)')
                db.exec('INSERT INTO items (value) VALUES (?)', [tx.payload])
                return { ok: true, state: db.commit() }
              } finally { db.close() }
            },
            query(state) {
              const db = openDb(state)
              try { return db.query('SELECT value FROM items ORDER BY rowid').rows } finally { db.close() }
            }
          }
        ` },
        topics: { items: { module: 'app/sql' } },
      })
      expect((await bound.materialized()).outcome).toBe('accepted')
      expect((await (await author.submit({ updates: [{ topic: 'items', input: 'one' }] })).materialized()).outcome).toBe('accepted')
      // The author's own default runtime loaded SQLite lazily, for its own replay
      expect(author.builtins.progress('chronolog:sqlite').phase).toBe('ready')
      const facts = await author.exportFacts()
      const publicCasNodes = await Promise.all([...author.cas.listKnownHashes('public')].map(async hash => ({ hash, bytes: (await author.cas.getRaw(hash, 'public'))! })))
      const module = await WebAssembly.compile(await sqliteWasm())
      let wraps = 0
      const builtins = createBuiltinRuntime({ providers: [sqliteProvider({ load: async () => { wraps++; return module } })] })
      const run = await runEphemeralHostedSession({
        genesisBytes: created.genesisBytes, signer: device.identity, publicOps: facts.publicOps, encryptedEnvelopes: [], publicCasNodes,
        maxSnapshotBytes: 0, builtins,
      }, async session => (await session.query('items')).value)
      expect(run.value).toEqual([['one']])
      expect(wraps).toBe(1)
    } finally { await author.close() }
  }, 60_000)
})
