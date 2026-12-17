import { beforeAll, describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, type ReducerInvocationInput } from '@chronolog/materializer'
import { MissingDependencyError, UnsupportedReducerRuntimeError } from '../../materializer/src/sandbox-errors.js'
import { fromWireError, toWireError } from '../../materializer/src/reducer-host.js'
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
let driver: Awaited<ReturnType<typeof createSqliteCasDriver>>
beforeAll(async () => { driver = await createSqliteCasDriver() })

describe('SQLite runtime availability is not application meaning', () => {
  it.each([
    "ctx.query('db', null)",
  ])('cannot catch missing SQLite through %s, including a reused VM image', async expression => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const source = `export default {reduce(state,tx,ctx){if(tx.payload){try{${expression}}catch{}}return {ok:true,state:'continued'}}}`
    const app = await cas.put(utf8(source), [], 'public'), sql = await cas.put(utf8(SQL_PROGRAM), [], 'public')
    const imports = { app: `cas:sha256-${app}`, db: `cas:sha256-${sql}` }
    const sandbox = new QuickJsSandbox({ vmImages: true })
    const input: ReducerInvocationInput = {
      imports, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'app', exportName: 'default', method: 'reduce',
      logId: 'ab'.repeat(32), state: null, payload: false,
      tx: { opId: 'cd'.repeat(32), author: 'ef'.repeat(1952), authorTimestampMs: 1, operationId: 'nested' },
      topics: { db: null },
      topicBindings: { db: { module: 'db' } },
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

it('worker diagnostics preserve scalar operation metadata without serializing inputs', () => {
  const original = Object.assign(Error('worker failed'), {
    code: 'WRITE_FAILED', operationId: 'op1', phase: 'submit', reason: 'vfs:stale_read', outcome: 'rejected', input: 'private',
  })
  const wire = structuredClone(toWireError(original))
  expect(wire).not.toHaveProperty('input')
  expect(fromWireError(wire)).toMatchObject({
    code: 'WRITE_FAILED', operationId: 'op1', phase: 'submit', reason: 'vfs:stale_read', outcome: 'rejected',
  })
})
