/**
 * Heavy builtins carried in a log (`chronolog:sqlite`, mirroring `log-interpreter.test.ts`):
 * - When a binding uses this build's own `SQLITE_BUILTIN_REF`, the device runs its own copy with zero CAS downloads.
 * - A non-SQL page never downloads or carries `sqlite-cas.wasm`.
 * - When a log pins another `chronolog:sqlite` body (e.g. a custom WASM or custom shim carried in the `chronolog.builtin`
 *   custom section), any replica fetches it from log CAS/host/peer, verifies its hash/bridge/imports/exports, compiles it,
 *   and executes it identically (both in-process and in a reducer worker).
 * - Malformed or incompatible carried builtin bodies are deterministically rejected (`vm:module_rejected` / `UnsupportedReducerRuntimeError`).
 */
import { utf8 } from '@chronolog/canonical'
import {
  BuiltinRejectedError,
  createInProcessSandbox,
  HostFaultError,
  loadSqliteBuiltin,
  QuickJsSandbox,
  readSqliteBuiltin,
  SQLITE_BRIDGE_ID,
  SQLITE_BUILTIN_REF,
  SQLITE_MODULE_SHIM,
  sqliteBuiltinBody,
  UnsupportedReducerRuntimeError,
} from '@chronolog/materializer'
import { seedStandardModules } from '@chronolog/materializer/std-modules'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, plainCasTransferBodies, putBlobDag, readBlobDag } from '@chronolog/records'
import { ownSqliteWasmBytes } from 'chronolog-db'
import { describe, expect, it, vi, type TestContext } from 'vitest'
import { instantiateSqliteBuiltin, sqliteProvider } from './builtin-providers.js'
import { ownSqliteBody } from './builtin-in-log.js'
import { stateRootOf } from './domain-tree.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogSession, type LogServiceApi } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { programRef } from './program-bodies.js'
import { DEFAULT_SQLITE_BUILTIN, SQLITE_BUILTIN_PROFILE, STANDARD_USES } from './program-registry.js'
import { createSourceReducerHost } from './test-reducer-host.js'

const SLACK = 1_000
const ref = (body: Uint8Array) => programRef(body)
const hashOf = (body: Uint8Array) => parseCasRef(ref(body))

const CUSTOM_SHIM = `${SQLITE_MODULE_SHIM}
export function builtinTag() { return 'carried-sqlite-v2'; }
`

const SQL_TAG_REDUCER = `
import { openDb, builtinTag } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state?.dbRoot ?? null);
    try {
      db.exec('CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT NOT NULL, tag TEXT NOT NULL)');
      db.exec('INSERT INTO items (text, tag) VALUES (?, ?)', [tx.payload.text, builtinTag()]);
      return { ok: true, state: { dbRoot: db.commit(), tag: builtinTag() } };
    } finally { db.close(); }
  },
  query(state) {
    if (!state?.dbRoot) return [];
    const db = openDb(state.dbRoot);
    try { return db.query('SELECT text, tag FROM items ORDER BY id').rows; } finally { db.close(); }
  },
};
`

/** The service as one device sees it: hides hashes in `gone` and records every hash requested via `getContent`. */
function watching(host: LogServiceApi, asked: string[], gone = new Set<string>()): LogServiceApi {
  return new Proxy(host, {
    get(target, name, receiver) {
      if (name === 'getContent') return async (...[logId, hashes, options]: Parameters<LogServiceApi['getContent']>) => {
        asked.push(...hashes)
        const { nodes, absent } = await target.getContent(logId, hashes, options)
        return { nodes: nodes.filter(n => !gone.has(n.hash)), absent: [...absent, ...hashes.filter(h => gone.has(h) && !absent.includes(h))] }
      }
      const value = Reflect.get(target, name, receiver) as unknown
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    },
  })
}

async function customSqliteBody(shim = CUSTOM_SHIM, bridge = SQLITE_BRIDGE_ID): Promise<Uint8Array<ArrayBuffer>> {
  const wasm = await ownSqliteWasmBytes()
  if (wasm === null) throw new Error('expected own sqlite-cas.wasm on disk in Node tests')
  return sqliteBuiltinBody(wasm, shim, bridge)
}

describe('built-in modules carried in the log (chronolog:sqlite)', () => {
  it('validates our own sqlite builtin body and rejects tampered imports or unknown bridge versions', async () => {
    const own = await ownSqliteBody()
    expect(own).not.toBeNull()
    expect(ref(own!)).toBe(SQLITE_BUILTIN_REF)
    expect(readSqliteBuiltin(own!)).toEqual({ bridge: SQLITE_BRIDGE_ID, shim: SQLITE_MODULE_SHIM })

    const futureBridge = await customSqliteBody(SQLITE_MODULE_SHIM, 'sqlite-bridge@99')
    expect(() => readSqliteBuiltin(futureBridge)).toThrow(UnsupportedReducerRuntimeError)

    // A minimal valid WASM module missing all required exports must be rejected deterministically
    const tinyWasm = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
    const badBody = sqliteBuiltinBody(tinyWasm, SQLITE_MODULE_SHIM, SQLITE_BRIDGE_ID)
    expect(() => readSqliteBuiltin(badBody)).toThrow(/builtin_memory/u)

    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await putBlobDag(cas, badBody, 'public')
    const badRef = ref(badBody)
    const modHash = await cas.put(utf8(`import { openDb } from 'chronolog:sqlite'; export default { reduce() { openDb(null); return { ok: true, state: 1 } } }`), [], 'public')
    const sandbox = new QuickJsSandbox({ loadSqliteBuiltin: instantiateSqliteBuiltin })
    try {
      const res = await sandbox.invoke({
        imports: {}, builtins: { 'chronolog:sqlite': badRef }, moduleSpecifier: `cas:sha256-${modHash}`, exportName: 'default',
        method: 'reduce', logId: 'ab'.repeat(32), state: null, payload: null, cas, casPartition: 'public', readOnly: false,
        maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1_000_000, topics: {},
      })
      expect(res).toMatchObject({ ok: false, code: 'vm:module_rejected' })
    } finally { sandbox.dispose() }
  })

  it('keeps no rejection of a body that this device had no memory for', { timeout: 60_000 }, async () => {
    const body = await customSqliteBody(`${SQLITE_MODULE_SHIM}\n// another body\n`)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await putBlobDag(cas, body, 'public')
    await expect(loadSqliteBuiltin(ref(body), cas, () => Promise.reject(new RangeError('WebAssembly.instantiate(): Out of memory: Cannot allocate Wasm memory for new instance'))))
      .rejects.toThrow(HostFaultError)
    expect(await loadSqliteBuiltin(ref(body), cas, instantiateSqliteBuiltin)).not.toBeInstanceOf(BuiltinRejectedError)
  })

  it('fetches, verifies, compiles and runs a log-carried custom chronolog:sqlite body identically across cold readers and worker threads', { timeout: 120_000 }, async (context: TestContext) => {
    const body = await customSqliteBody()
    const bodyRef = ref(body)
    expect(bodyRef).not.toBe(SQLITE_BUILTIN_REF)

    const clock = { ms: 1_700_000_000_000 }, now = () => clock.ms
    const notary = createLogIdentity(), owner = createLogIdentity()
    const host = new LogService({ identity: notary, store: new MemoryBytesStore(), now, autoVote: false })
    const genesis = await createLog(host, { creator: owner, finality: notaryPolicy(notary.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }) })
    expect(genesis.builtins[DEFAULT_SQLITE_BUILTIN]).toBe(SQLITE_BUILTIN_REF)

    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox({ loadSqliteBuiltin: instantiateSqliteBuiltin }) }, now })
    context.onTestFinished(() => setup.close())
    await setup.bootFromHost()

    const entry = { relation: 'registry_entry', at: '/', registry: 'builtin', name: 'sqlite-v2', ref: bodyRef, profile: SQLITE_BUILTIN_PROFILE } as const
    const allows = { relation: 'settings', topic: '/', allows: [...STANDARD_USES, 'sqlite-v2'].sort() } as const
    // Refused until the builtin body is actually uploaded to the log's public CAS
    await expect(setup.submitAuthority([entry, allows])).rejects.toThrow(/CONTENT_UNAVAILABLE/u)

    await putBlobDag(cas, body, 'public')
    expect(await setup.submitAuthority([entry, allows])).toMatchObject({ ok: true })
    const modRef = `cas:sha256-${await cas.put(utf8(SQL_TAG_REDUCER), [], 'public')}`
    expect(await setup.bindTopic({ topic: 'items', module: modRef, builtins: { 'chronolog:sqlite': 'sqlite-v2' }, initialState: null })).toMatchObject({ ok: true })

    const open = async (options: { readonly host?: LogServiceApi; readonly store?: MemoryBytesStore; readonly reducerHost?: ReturnType<typeof createSourceReducerHost> } = {}) => {
      const app = await LogApplicationSession.open({
        genesis, identity: owner, host: options.host ?? host, store: options.store ?? new MemoryBytesStore(),
        syncIntervalMs: 0, prefetch: false, checkpoints: { publishEvery: 0 }, now,
        ...(options.reducerHost !== undefined ? { reducerHost: options.reducerHost } : {}),
      })
      context.onTestFinished(() => app.close())
      await app.sync()
      return app
    }

    const author = await open()
    const w1 = await author.write('items', 'add', { text: 'hello' })
    expect(await w1.materialized()).toMatchObject({ outcome: 'accepted' })
    expect(await author.query('items', null)).toEqual([['hello', 'carried-sqlite-v2']])

    // Cold reader fetches the foreign builtin from the service, verifies, compiles and runs it identically
    const readerStore = new MemoryBytesStore()
    const reader = await open({ store: readerStore })
    expect(await reader.query('items', null)).toEqual([['hello', 'carried-sqlite-v2']])
    expect(stateRootOf(reader.session.getEngine())).toBe(stateRootOf(author.session.getEngine()))
    await reader.close()

    // Reopened reader already has the builtin in its CAS and never asks the host for it again
    const asked: string[] = []
    const reopened = await open({ store: readerStore, host: watching(host, asked, new Set([hashOf(body)])) })
    expect(await reopened.query('items', null)).toEqual([['hello', 'carried-sqlite-v2']])
    expect(asked).not.toContain(hashOf(body))

    // Real worker thread (`createSourceReducerHost`) runs the foreign carried sqlite body identically
    const workerHost = createSourceReducerHost()
    context.onTestFinished(() => workerHost.close())
    const workerApp = await open({ reducerHost: workerHost })
    expect(await workerApp.query('items', null)).toEqual([['hello', 'carried-sqlite-v2']])
    expect(stateRootOf(workerApp.session.getEngine())).toBe(stateRootOf(author.session.getEngine()))
  })

  it('carries SQLITE_BUILTIN_REF lazily only for SQL logs (never for CRDT logs) and skips CAS download on matching builds', { timeout: 60_000 }, async (context: TestContext) => {
    const notary = createLogIdentity(), owner = createLogIdentity()
    const host = new LogService({ identity: notary, store: new MemoryBytesStore() })

    // 1. Non-SQL page: carryBuiltins() never uploads or touches SQLite
    const crdtGenesis = await createLog(host, { creator: owner, finality: notaryPolicy(notary.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }) })
    const crdtApp = await LogApplicationSession.open({ genesis: crdtGenesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false })
    context.onTestFinished(() => crdtApp.close())
    await crdtApp.sync()
    const crdtImports = await seedStandardModules(crdtApp.cas, ['chronolog/crdt'])
    expect((await crdtApp.session.bindTopic({ topic: 'c', module: crdtImports['chronolog/crdt']!, exportName: 'pnCounter', imports: crdtImports })).ok).toBe(true)
    await crdtApp.session.carryBuiltins()
    expect(crdtApp.session.owesBuiltins).toBe(true)
    expect((await host.getContent(crdtGenesis.logId, [parseCasRef(SQLITE_BUILTIN_REF)])).nodes).toEqual([])

    // 2. SQL page: carryBuiltins() uploads SQLITE_BUILTIN_REF once, persists builtinsThere, and a matching reader asks 0 times for it
    const sqlGenesis = await createLog(host, { creator: owner, finality: notaryPolicy(notary.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }) })
    const ownerStore = new MemoryBytesStore()
    const sqlApp = await LogApplicationSession.open({ genesis: sqlGenesis, identity: owner, host, store: ownerStore, syncIntervalMs: 0, prefetch: false })
    context.onTestFinished(() => sqlApp.close())
    await sqlApp.sync()
    const sqlImports = await seedStandardModules(sqlApp.cas, ['chronolog/sql'])
    expect((await sqlApp.session.bindTopic({ topic: 'db', module: sqlImports['chronolog/sql']!, imports: sqlImports })).ok).toBe(true)
    await sqlApp.session.carryBuiltins()
    await vi.waitFor(() => { expect(sqlApp.session.owesBuiltins).toBe(false) })
    const pulled = await host.getContent(sqlGenesis.logId, [parseCasRef(SQLITE_BUILTIN_REF)], { closure: true })
    expect(pulled.nodes.length).toBeGreaterThan(0)
    const verifyCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const plain = await plainCasTransferBodies(pulled.nodes.map(n => ({ hash: n.hash, body: n.encoded })), verifyCas.maxChunkBytes + 65_536)
    await verifyCas.putManyVerified(pulled.nodes.map((n, i) => ({ hash: n.hash, bytes: plain[i]!, partition: 'public' as const })))
    const hostedBody = await readBlobDag(verifyCas, parseCasRef(SQLITE_BUILTIN_REF), 'public')
    expect(hostedBody).not.toBeNull()
    expect(ref(hostedBody!)).toBe(SQLITE_BUILTIN_REF)
    await sqlApp.close()

    // Reopen remembers builtinsThere = true (no second upload)
    const reopened = await LogApplicationSession.open({ genesis: sqlGenesis, identity: owner, host, store: ownerStore, syncIntervalMs: 0, prefetch: false })
    context.onTestFinished(() => reopened.close())
    expect(reopened.session.owesBuiltins).toBe(false)

    // Cold reader on the same build never downloads SQLITE_BUILTIN_REF from CAS (uses its own copy)
    const asked: string[] = []
    const reader = await LogApplicationSession.open({ genesis: sqlGenesis, identity: owner, host: watching(host, asked), store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false })
    context.onTestFinished(() => reader.close())
    await reader.sync()
    const w = await reader.write('db', 'migrate', { command: 'migrate', arguments: { statements: ['CREATE TABLE t (x INTEGER)'] } })
    expect(await w.materialized()).toMatchObject({ outcome: 'accepted' })
    expect(asked).not.toContain(parseCasRef(SQLITE_BUILTIN_REF))
  })

  it('sqliteProvider supports custom bytes() for load/module sources, caches url bytes, and carryBuiltins retries after a null-bytes attempt', { timeout: 60_000 }, async (context: TestContext) => {
    const rawWasm = await ownSqliteWasmBytes()
    expect(rawWasm).not.toBeNull()
    const wasmBytes = rawWasm!
    const mod = await WebAssembly.compile(new Uint8Array(wasmBytes))
    const byModule = sqliteProvider({ module: mod, bytes: async () => wasmBytes })
    expect(await byModule.bytes?.()).toBe(wasmBytes)

    let fetches = 0
    const fakeFetch: typeof fetch = async () => {
      fetches++
      return new Response(new Uint8Array(wasmBytes), { status: 200, headers: { 'content-type': 'application/wasm' } })
    }
    const byUrl = sqliteProvider({ url: 'https://example.invalid/sqlite-cas.wasm', fetch: fakeFetch })
    await byUrl.load({ priority: 'high', signal: new AbortController().signal, progress: () => {} })
    const cached = await byUrl.bytes?.()
    expect(cached?.byteLength).toBe(wasmBytes.byteLength)
    expect(fetches).toBe(1)

    // carryBuiltins must not latch permanently when an earlier attempt had no bytes available
    const notary = createLogIdentity(), owner = createLogIdentity()
    const host = new LogService({ identity: notary, store: new MemoryBytesStore() })
    const genesis = await createLog(host, { creator: owner, finality: notaryPolicy(notary.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }) })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false })
    context.onTestFinished(() => app.close())
    await app.sync()
    const sqlImports = await seedStandardModules(app.cas, ['chronolog/sql'])
    expect((await app.session.bindTopic({ topic: 'db', module: sqlImports['chronolog/sql']!, imports: sqlImports })).ok).toBe(true)

    await app.session.carryBuiltins({ getWasmBytes: async () => null })
    expect(app.session.owesBuiltins).toBe(true)
    expect((await host.getContent(genesis.logId, [parseCasRef(SQLITE_BUILTIN_REF)])).nodes).toEqual([])

    await app.session.carryBuiltins({ getWasmBytes: async () => rawWasm })
    expect(app.session.owesBuiltins).toBe(false)
    expect((await host.getContent(genesis.logId, [parseCasRef(SQLITE_BUILTIN_REF)])).nodes.length).toBeGreaterThan(0)
  })
})
