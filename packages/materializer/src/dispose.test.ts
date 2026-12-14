import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { loadQuickJsModule, QuickJsSandbox, type ReducerInvocationInput } from './quickjs-sandbox.js'

const COUNTER = `export default {
  reduce(state, tx) { return { ok: true, state: state + tx.payload.delta } },
  query(state) { return state },
}`

describe('QuickJsSandbox.dispose', () => {
  it('releases pooled runtimes, preserves returned values and rejects further calls', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const hash = await cas.put(utf8(COUNTER), [], 'public')
    const reduce: ReducerInvocationInput = {
      imports: { counter: `cas:sha256-${hash}` }, builtins: {}, moduleSpecifier: 'counter', exportName: 'default',
      logId: 'ab'.repeat(32), method: 'reduce', state: 0, payload: { delta: 2 }, topics: {},
      tx: { opId: '1'.repeat(64), author: '2'.repeat(3904), operationId: 'a', authorTimestampMs: 1 },
      cas, casPartition: 'public', readOnly: false, publicOnly: false, executionState: null,
      maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 200_000,
    }
    // A local query without an image uses a pooled runtime that dispose must release.
    const sandbox = new QuickJsSandbox({ vmImages: false })
    const query: ReducerInvocationInput = { ...reduce, method: 'query', state: 2, payload: null, local: true, readOnly: true }
    try {
      const result = await sandbox.invoke(reduce)
      expect(result).toEqual({ ok: true, value: { ok: true, state: 2 } })
      expect(await sandbox.invoke(query)).toEqual({ ok: true, value: 2 })
      sandbox.dispose()
      sandbox.dispose()
      expect(sandbox.disposed).toBe(true)
      expect(result).toEqual({ ok: true, value: { ok: true, state: 2 } })
      await expect(sandbox.invoke(reduce)).rejects.toThrow('SANDBOX_DISPOSED')
      await expect(sandbox.invoke(query)).rejects.toThrow('SANDBOX_DISPOSED')
    } finally { sandbox.dispose() }
  })

  it('shares one QuickJS instance per compiled WebAssembly module across sandboxes', async () => {
    const qjs = await loadQuickJsModule()
    const { createRequire } = await import('node:module')
    const { readFile } = await import('node:fs/promises')
    const wasmPath = createRequire(import.meta.url).resolve('@jitl/quickjs-ng-wasmfile-release-sync/wasm')
    const wasmModule = await WebAssembly.compile(await readFile(wasmPath))
    const [a, b] = await Promise.all([loadQuickJsModule(wasmModule), loadQuickJsModule(wasmModule)])
    expect(a).toBe(b)
    expect(a).not.toBe(qjs)
  })
})
