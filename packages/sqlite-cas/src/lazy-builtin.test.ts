import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { BuiltinRuntime, QuickJsSandbox, type BuiltinProvider } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { SQLITE_CAS_BUILTIN_ID } from './driver.js'

it('never loads SQLite for a program that does not import it', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hash = await cas.put(utf8('export default { reduce() { return { ok: true, state: 1 } } }'), [], 'private')
  let loads = 0
  const provider: BuiltinProvider<'chronolog:sqlite'> = {
    builtin: 'chronolog:sqlite', id: SQLITE_CAS_BUILTIN_ID, label: 'SQLite',
    load: async () => { loads++; throw new Error('SQLITE_LOADED') },
  }
  const sandbox = new QuickJsSandbox({ builtins: new BuiltinRuntime({ providers: [provider] }) })
  try {
    const res = await sandbox.invoke({
      imports: { 'app/m': `cas:sha256-${hash}` }, builtins: { 'chronolog:sqlite': SQLITE_CAS_BUILTIN_ID }, moduleSpecifier: 'app/m', exportName: 'default',
      logId: 'ab'.repeat(32), method: 'reduce', state: null, payload: 'x', topics: {},
      tx: { opId: 'c'.repeat(64), author: 'd'.repeat(64), authorTimestampMs: 1, operationId: 'op' },
      cas, casPartition: 'private', readOnly: false, executionState: null, publicOnly: false,
      maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 2_000_000,
    })
    expect(res.ok).toBe(true)
    expect(loads).toBe(0)
  } finally { sandbox.dispose() }
})
