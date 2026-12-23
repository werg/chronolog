import { describe, expect, it } from 'vitest'
import { perfCounters, utf8 } from '@chronolog/canonical'
import { BuiltinRuntime, QuickJsSandbox, UnsupportedReducerRuntimeError, type BuiltinProvider, type ReducerInvocationInput, type SqliteBuiltinDriver } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver, SQLITE_CAS_BUILTIN_ID } from './driver.js'

const SQL_SOURCE = `
  import { openDb } from 'chronolog:sqlite';
  export default { reduce(state, tx) {
    const db = openDb(state?.dbRoot ?? null);
    db.exec('CREATE TABLE IF NOT EXISTS t (v TEXT NOT NULL)');
    db.exec('INSERT INTO t (v) VALUES (?)', [String(tx.payload)]);
    const rows = db.query('SELECT count(*) AS n FROM t').rows[0];
    return { ok: true, state: { dbRoot: db.commit(), rows } };
  } };
`
const PLAIN_SOURCE = `export default { reduce(state, tx) { return { ok: true, state: { n: (state?.n ?? 0) + 1 } } } }`

async function fixture(source: string) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hash = await cas.put(utf8(source), [], 'private')
  return (state: unknown, payload: string): ReducerInvocationInput => ({
    imports: { 'app/m': `cas:sha256-${hash}` }, builtins: { 'chronolog:sqlite': SQLITE_CAS_BUILTIN_ID }, moduleSpecifier: 'app/m', exportName: 'default',
    logId: 'ab'.repeat(32), method: 'reduce', state: state as never, payload, topics: {},
    tx: { opId: 'c'.repeat(64), author: 'd'.repeat(64), authorTimestampMs: 1, operationId: 'op', payload } as never,
    cas, casPartition: 'private', readOnly: false, executionState: null, publicOnly: false,
    maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 2_000_000, reportUsage: true,
  })
}

function countingProvider(failures = 0): { provider: BuiltinProvider<'chronolog:sqlite'>; loads: () => number } {
  let loads = 0
  let fail = failures
  return {
    loads: () => loads,
    provider: {
      builtin: 'chronolog:sqlite', id: SQLITE_CAS_BUILTIN_ID, label: 'SQLite',
      async load(context) {
        loads++
        context.progress({ phase: 'compiling' })
        if (fail-- > 0) throw new Error('SQLITE_UNAVAILABLE')
        return createSqliteCasDriver()
      },
    },
  }
}

describe('chronolog:sqlite from a provider', () => {
  it('loads once, when a program first imports it, and answers exactly as a preloaded driver', async () => {
    const input = await fixture(SQL_SOURCE)
    // Warm VM images are shared by every sandbox of a process and change the reported jsTicks of
    // a restored call: compare cold calls, so only the load can make a difference
    const eager = new QuickJsSandbox({ sqliteDriver: await createSqliteCasDriver(), vmImages: false })
    const { provider, loads } = countingProvider()
    const builtins = new BuiltinRuntime({ providers: [provider] })
    const lazy = new QuickJsSandbox({ builtins, vmImages: false })
    try {
      let eagerState: unknown = null
      let lazyState: unknown = null
      const before = perfCounters()['vm.reduce'] ?? 0
      for (const payload of ['a', 'b', 'c']) {
        const [e, l] = [await eager.invoke(input(eagerState, payload)), await lazy.invoke(input(lazyState, payload))]
        // Same value, same fuel and usage: the interrupted first attempt leaves no trace
        expect(l).toEqual(e)
        if (!e.ok || !l.ok) throw new Error('unexpected refusal')
        eagerState = (e.value as { state: unknown }).state
        lazyState = (l.value as { state: unknown }).state
      }
      expect(loads()).toBe(1)
      // One count per call, however many attempts it took
      expect((perfCounters()['vm.reduce'] ?? 0) - before).toBe(6)
      expect(builtins.state()).toEqual([expect.objectContaining({ key: 'chronolog:sqlite', phase: 'ready', reason: 'required', error: null })])
      expect(builtins.usedBy('ab'.repeat(32))).toEqual(['chronolog:sqlite'])
    } finally { eager.dispose(); lazy.dispose() }
  })

  it('is loaded before the first run of a program that imports it: no run is started and thrown away', async () => {
    const input = await fixture(SQL_SOURCE)
    const cas = input(null, 'a').cas
    // Reached through a module of the import map, as the page topics' standard programs are
    const entry = await cas.put(utf8(`export { default } from 'app/m'`), [], 'private')
    const through = (state: unknown, payload: string): ReducerInvocationInput => {
      const one = input(state, payload)
      return { ...one, imports: { ...one.imports, 'app/entry': `cas:sha256-${entry}` }, moduleSpecifier: 'app/entry' }
    }
    for (const make of [input, through]) {
      const { provider, loads } = countingProvider()
      const sandbox = new QuickJsSandbox({ builtins: new BuiltinRuntime({ providers: [provider] }), vmImages: false })
      const contexts = (): number => perfCounters()['vm.newContext'] ?? 0
      try {
        const before = contexts()
        expect((await sandbox.invoke(make(null, 'a'))).ok).toBe(true)
        expect(contexts() - before).toBe(1)
        expect(loads()).toBe(1)
      } finally { sandbox.dispose() }
    }
  })

  it('never loads for a program that does not import it', async () => {
    const input = await fixture(PLAIN_SOURCE)
    const { provider, loads } = countingProvider()
    const sandbox = new QuickJsSandbox({ builtins: new BuiltinRuntime({ providers: [provider] }) })
    try {
      const res = await sandbox.invoke(input(null, 'x'))
      expect(res.ok).toBe(true)
      expect(loads()).toBe(0)
    } finally { sandbox.dispose() }
  })

  it('a failed load stays a host fault, and the next call tries again', async () => {
    const input = await fixture(SQL_SOURCE)
    const { provider, loads } = countingProvider(1)
    const builtins = new BuiltinRuntime({ providers: [provider] })
    const sandbox = new QuickJsSandbox({ builtins })
    try {
      await expect(sandbox.invoke(input(null, 'a'))).rejects.toBeInstanceOf(UnsupportedReducerRuntimeError)
      expect(builtins.progress('chronolog:sqlite')).toMatchObject({ phase: 'failed' })
      const res = await sandbox.invoke(input(null, 'a'))
      expect(res.ok).toBe(true)
      expect(loads()).toBe(2)
    } finally { sandbox.dispose() }
  })

  it('without a provider the program stays unsupported (never a refusal)', async () => {
    const input = await fixture(SQL_SOURCE)
    const sandbox = new QuickJsSandbox({ builtins: new BuiltinRuntime() })
    try {
      await expect(sandbox.invoke(input(null, 'a'))).rejects.toBeInstanceOf(UnsupportedReducerRuntimeError)
    } finally { sandbox.dispose() }
  })

  it('serves no provider pinned to another builtin id', async () => {
    const input = await fixture(SQL_SOURCE)
    let loads = 0
    const other: BuiltinProvider<'chronolog:sqlite'> = {
      builtin: 'chronolog:sqlite', id: 'sqlite-cas@1#sha256-' + '0'.repeat(64), label: 'SQLite',
      load: async () => { loads++; return { builtinId: 'other' } as SqliteBuiltinDriver },
    }
    const sandbox = new QuickJsSandbox({ builtins: new BuiltinRuntime({ providers: [other] }) })
    try {
      await expect(sandbox.invoke(input(null, 'a'))).rejects.toBeInstanceOf(UnsupportedReducerRuntimeError)
      expect(loads).toBe(0)
    } finally { sandbox.dispose() }
  })

  it('takes a driver a prefetch loaded without an interrupted attempt', async () => {
    const input = await fixture(SQL_SOURCE)
    const { provider, loads } = countingProvider()
    const builtins = new BuiltinRuntime({ providers: [provider], schedule: work => work() })
    builtins.prefetch(['chronolog:sqlite'], 'declared')
    await builtins.load('chronolog:sqlite', { reason: 'declared' })
    const sandbox = new QuickJsSandbox({ builtins })
    try {
      expect((await sandbox.invoke(input(null, 'a'))).ok).toBe(true)
      expect(loads()).toBe(1)
      expect(builtins.state()[0]).toMatchObject({ reason: 'declared', phase: 'ready' })
    } finally { sandbox.dispose() }
  })
})
