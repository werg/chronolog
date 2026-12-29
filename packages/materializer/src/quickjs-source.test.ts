import { readFileSync } from 'node:fs'
import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { provideQuickJsWasm } from './quickjs-source.js'

it('runs on the QuickJS the host says it keeps, and asks again after a load that failed', async () => {
  let asked = 0
  provideQuickJsWasm(async () => {
    if (++asked === 1) throw new Error('not there yet')
    return WebAssembly.compile(readFileSync(new URL('../wasm/quickjs.wasm', import.meta.url)))
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const program = await cas.put(utf8('export default { query(_state, input) { return input + 1 } }'))
  const sandbox = new QuickJsSandbox()
  const run = () => sandbox.invoke({
    imports: { 'app/one': `cas:sha256-${program}` }, builtins: {}, moduleSpecifier: 'app/one', exportName: 'default', method: 'query', state: null, payload: 1,
    tx: { opId: '0'.repeat(64), author: '1'.repeat(3904), authorTimestampMs: 1, operationId: 'one' }, topics: {}, cas,
    casPartition: 'private', readOnly: true, maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 10_000_000, logId: 'ab'.repeat(32),
  })
  try {
    await expect(run()).rejects.toThrow()
    expect(await run()).toMatchObject({ ok: true, value: 2 })
    expect(asked).toBe(2)
  } finally { sandbox.dispose() }
})
