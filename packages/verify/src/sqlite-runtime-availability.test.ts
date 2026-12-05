import { beforeAll, describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { bytesToHex, DEFAULT_RUNTIME_MANIFEST, generateSigningKeyPair, genesisLogId, signOperationCore, verifySignedOperation, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, TopicKernel, type ReducerInvocationInput } from '@chronolog/materializer'
import { PreparedInterpretation } from '../../materializer/src/interpretation-host.js'
import { RevisionFrontierStore } from '../../materializer/src/revision-adoption.js'
import { MissingDependencyError, UnsupportedReducerRuntimeError } from '../../materializer/src/sandbox-errors.js'
import { fromWireError, toWireError } from '../../materializer/src/reducer-host.js'
import { createLogGenesis } from '../../peer-session/src/genesis.js'
import { createNodeReducerHost } from '../../peer-session/src/native.js'
import { createSqliteCasDriver } from '../../sqlite-cas/src/driver.js'

const SQL_PROGRAM = `import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state?.root ?? null);
    db.exec('CREATE TABLE IF NOT EXISTS values_table (value TEXT NOT NULL)', [], {mode:'admin'});
    db.exec('INSERT INTO values_table VALUES (?)', [tx.payload], {mode:'admin'});
    return {ok:true,state:{root:db.commit()}};
  },
  query(state) { return openDb(state?.root ?? null).query('SELECT value FROM values_table').rows; }
};`
let signer: Awaited<ReturnType<typeof generateSigningKeyPair>>
let driver: Awaited<ReturnType<typeof createSqliteCasDriver>>
beforeAll(async () => { [signer, driver] = await Promise.all([generateSigningKeyPair(), createSqliteCasDriver()]) })

async function fixture(declared: boolean) {
  const builtins = Object.fromEntries(Object.entries(DEFAULT_RUNTIME_MANIFEST.builtins).filter(([name]) => declared || name !== 'chronolog:sqlite'))
  const created = await createLogGenesis({ creator: { publicKey: bytesToHex(signer.publicKeyBytes) }, privateLog: false,
    runtime: { js: DEFAULT_RUNTIME_MANIFEST.js, builtins },
    imports: { app: SQL_PROGRAM }, topics: { app: { module: 'app', initialState: null } } })
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store, scope: created.logId })
  await cas.putManyVerified(created.casNodes)
  const signed = await signOperationCore({ version: 1, logId: genesisLogId(created.genesisBytes), author: signer.publicKeyBytes,
    operationId: 'one-sql-request', authorTimestampMs: 1n, nonce: new Uint8Array(16), visibility: 'public',
    updates: [{ topic: 'app', input: 'executed' }] }, signer.privateKey)
  const input = { ...await verifySignedOperation(signed), verified: true }
  const frontier = new RevisionFrontierStore(store, { logId: created.logId, topic: 'application' })
  return { kernel: { genesis: created.genesisBytes, cas }, signed, input, frontier }
}

async function workerHost(enabled: boolean) {
  if (!enabled) return undefined
  const host = createNodeReducerHost()
  await expect.poll(() => host.workersReady, { timeout: 20000, interval: 10 }).toBe(true)
  return host
}

describe('SQLite runtime availability is not application meaning', () => {
  it.each([false, true])('suspends raw replay and candidate authority until the declared driver is available (worker=%s)', async worker => {
    const f = await fixture(true), host = await workerHost(worker)
    const options = { ...f.kernel, ...(host === undefined ? {} : { reducerHost: host }) }
    const kernel = new TopicKernel(options)
    try {
      await expect(kernel.materialize([f.input])).rejects.toBeInstanceOf(UnsupportedReducerRuntimeError)
      expect(await PreparedInterpretation.prepare({ kernel: options, facts: [f.signed] }))
        .toEqual({ kind: 'unsupported', reason: 'execution-runtime' })
      expect(await f.frontier.read()).toBeNull()
      // The exact same immutable genesis and signed fact succeed when local capability is supplied.
      const available = await PreparedInterpretation.prepare({ kernel: { ...options, sqliteDriver: driver }, facts: [f.signed] })
      expect(available.kind).toBe('prepared')
      if (available.kind !== 'prepared') throw new Error(JSON.stringify(available))
      try {
        expect(await available.candidate.query('app', null)).toEqual([['executed']])
        expect((await available.candidate.verify()).kind).toBe('verified')
        expect((await available.candidate.adopt({ frontier: f.frontier, expectedFrontier: null })).kind).toBe('advanced')
      } finally { available.candidate.dispose() }
      if (host !== undefined) expect(host.workersReady).toBe(true)
    } finally { kernel.dispose(); await host?.close() }
  }, 30000)

  it.each([false, true])('keeps an undeclared import a deterministic rejection with or without the driver (worker=%s)', async worker => {
    const f = await fixture(false), host = await workerHost(worker)
    try {
      const results = []
      for (const sqliteDriver of [undefined, driver]) {
        const kernel = new TopicKernel({ ...f.kernel, ...(host === undefined ? {} : { reducerHost: host }), ...(sqliteDriver === undefined ? {} : { sqliteDriver }) })
        try {
          const materialized = await kernel.materialize([f.input])
          expect(materialized.outcomes).toHaveLength(1)
          expect(materialized.outcomes[0]).toMatchObject({ outcome: 'rejected', rejectionCode: 'vm:module_load_error' })
          expect(materialized.outcomes[0]!.rejectionDetail).toContain('BUILTIN_NOT_ENABLED:chronolog:sqlite')
          expect(kernel.revision().complete).toBe(true)
          results.push(kernel.revision())
        } finally { kernel.dispose() }
      }
      expect(results[0]).toEqual(results[1])
    } finally { await host?.close() }
  }, 30000)

  it.each([
    "ctx.query('db', null)",
    "ctx.can('writer')",
    "ctx.mountQuery('remote', 'db', null)",
  ])('cannot catch missing SQLite through %s, including a reused VM image', async expression => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const source = `export default {reduce(state,tx,ctx){if(tx.payload){try{${expression}}catch{}}return {ok:true,state:'continued'}}}`
    const app = await cas.put(utf8(source), [], 'public'), sql = await cas.put(utf8(SQL_PROGRAM), [], 'public')
    const imports = { app: `cas:sha256-${app}`, db: `cas:sha256-${sql}` }
    const mountedTopics = { $reducers: { runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue, imports, topics: { db: { module: 'db' } } }, db: null }
    const sandbox = new QuickJsSandbox({ vmImages: true })
    const input: ReducerInvocationInput = {
      imports, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'app', exportName: 'default', method: 'reduce',
      logId: 'ab'.repeat(32), state: null, payload: false,
      tx: { opId: 'cd'.repeat(32), author: 'ef'.repeat(1952), authorTimestampMs: 1, operationId: 'nested' },
      topics: { db: null, $admission: null, $mounts: { mounts: { remote: { logId: '12'.repeat(32), privateLog: false,
        stateRoot: '34'.repeat(32), executionState: {}, topics: mountedTopics } } } },
      topicBindings: { db: { module: 'db' }, $admission: { module: 'db' } },
      executionState: null, publicOnly: false, cas, casPartition: 'public', readOnly: false,
      maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 200000,
    }
    try {
      expect(await sandbox.invoke(input)).toEqual({ ok: true, value: { ok: true, state: 'continued' } })
      await expect(sandbox.invoke({ ...input, payload: true })).rejects.toBeInstanceOf(UnsupportedReducerRuntimeError)
      expect(await sandbox.invoke(input)).toEqual({ ok: true, value: { ok: true, state: 'continued' } })
    } finally { sandbox.dispose() }
  })

  it('rejects a declared SQLite version that differs from the provided engine', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), app = await cas.put(utf8(SQL_PROGRAM), [], 'public')
    const sandbox = new QuickJsSandbox({ sqliteDriver: driver })
    try {
      await expect(sandbox.invoke({ imports: { app: `cas:sha256-${app}` }, builtins: { 'chronolog:sqlite': 'sqlite-cas@different' },
        moduleSpecifier: 'app', exportName: 'default', method: 'query', logId: 'ab'.repeat(32), state: null, payload: null,
        topics: {}, executionState: null, publicOnly: false, cas, casPartition: 'public', readOnly: true,
        maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 200000 })).rejects.toBeInstanceOf(UnsupportedReducerRuntimeError)
    } finally { sandbox.dispose() }
  })

  it('preserves host interruption identity and missing-input source across the worker codec', () => {
    const required = { js: DEFAULT_RUNTIME_MANIFEST.js, builtins: { 'chronolog:sqlite': driver.builtinId } }, supported = { js: DEFAULT_RUNTIME_MANIFEST.js, builtins: {} }
    const original = new UnsupportedReducerRuntimeError('local SQLite unavailable', required, supported)
    const restored = fromWireError(structuredClone(toWireError(original)))
    expect(restored).toBeInstanceOf(UnsupportedReducerRuntimeError)
    expect(restored).toMatchObject({ reason: original.reason, required, supported, code: 'UNSUPPORTED_REDUCER_RUNTIME' })
    const missing = new MissingDependencyError('ab'.repeat(32), 'op', undefined, 'cd'.repeat(32))
    const received = fromWireError(structuredClone(toWireError(missing)))
    expect(received).toBeInstanceOf(MissingDependencyError)
    expect(received).toMatchObject({ hash: missing.hash, kind: 'op', source: missing.source })
  })
})
