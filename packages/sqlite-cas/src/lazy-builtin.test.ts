import { expect, it } from 'vitest'
import { perfCounters, utf8 } from '@chronolog/canonical'
import { BuiltinRuntime, QuickJsSandbox, type ReducerInvocationInput } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver, SQLITE_CAS_BUILTIN_ID } from './driver.js'

const SQL = `import { openDb } from 'chronolog:sqlite'
export default { reduce() { return { ok: true, state: openDb(null).query('SELECT 1 AS n').rows } } }`

async function setup(source: string) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), hash = await cas.put(utf8(source), [], 'private')
  let loads = 0
  const sandbox = new QuickJsSandbox({
    vmImages: false,
    builtins: new BuiltinRuntime({ providers: [{ builtin: 'chronolog:sqlite', id: SQLITE_CAS_BUILTIN_ID, label: 'SQLite', load: () => { loads++; return createSqliteCasDriver() } }] }),
  })
  const input: ReducerInvocationInput = {
    imports: { 'app/m': `cas:sha256-${hash}` }, builtins: { 'chronolog:sqlite': SQLITE_CAS_BUILTIN_ID }, moduleSpecifier: 'app/m', exportName: 'default',
    logId: 'ab'.repeat(32), method: 'reduce', state: null, payload: 'x', topics: {},
    tx: { opId: 'c'.repeat(64), author: 'd'.repeat(64), authorTimestampMs: 1, operationId: 'op' },
    cas, casPartition: 'private', readOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 2_000_000,
  }
  return { cas, input, sandbox, loads: () => loads }
}

it('never loads SQLite for a program that does not import it', async () => {
  const { sandbox, input, loads } = await setup('export default { reduce() { return { ok: true, state: 1 } } }')
  try {
    expect((await sandbox.invoke(input)).ok).toBe(true)
    expect(loads()).toBe(0)
  } finally { sandbox.dispose() }
})

it('loads SQLite before the first run of a program that imports it: no run is started and thrown away', async () => {
  for (const through of [false, true]) {
    const { sandbox, input, cas, loads } = await setup(SQL), contexts = (): number => perfCounters()['vm.newContext'] ?? 0
    // Reached through a module of the import map, as the page topics' standard programs are
    const entry = await cas.put(utf8(`export { default } from 'app/m'`), [], 'private')
    try {
      const before = contexts()
      expect((await sandbox.invoke(through ? { ...input, imports: { ...input.imports, 'app/entry': `cas:sha256-${entry}` }, moduleSpecifier: 'app/entry' } : input)).ok).toBe(true)
      expect([contexts() - before, loads()]).toEqual([1, 1])
    } finally { sandbox.dispose() }
  }
})
