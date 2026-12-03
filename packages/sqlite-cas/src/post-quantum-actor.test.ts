import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, MLDSA65_PUBLIC_KEY_BYTES } from '@chronolog/protocol'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver, SQLITE_CAS_BUILTIN_ID } from './driver.js'

describe('SQLite ML-DSA-65 identity boundary', () => {
  it('pins the rebuilt WASM in both the driver and default runtime', () => {
    const bytes = readFileSync(new URL('../wasm/sqlite-cas.wasm', import.meta.url))
    const manifest = JSON.parse(readFileSync(new URL('../wasm/manifest.json', import.meta.url), 'utf8')) as { wasmSha256: string; builtinId: string; wasmBytes: number }
    const hash = createHash('sha256').update(bytes).digest('hex')
    expect(manifest.wasmSha256).toBe(hash)
    expect(manifest.wasmBytes).toBe(bytes.length)
    expect(manifest.builtinId).toBe(`sqlite-cas@1#sha256-${hash}`)
    expect(SQLITE_CAS_BUILTIN_ID).toBe(manifest.builtinId)
    expect(DEFAULT_RUNTIME_MANIFEST.builtins['chronolog:sqlite']).toBe(manifest.builtinId)
  })

  it('keeps the entire actor in SQL scalars and transaction rows, including a different final byte', async () => {
    const driver = await createSqliteCasDriver()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = await cas.put(utf8(`
      import { openDb } from 'chronolog:sqlite';
      export default { reduce() {
        const db = openDb(null);
        return { ok: true, state: db.query('SELECT actor(), author, op_id() FROM chronolog_tx').rows[0] };
      } };
    `), [], 'private')
    const sandbox = new QuickJsSandbox({ sqliteDriver: driver })
    const prefix = 'ab'.repeat(MLDSA65_PUBLIC_KEY_BYTES - 1)
    const opId = 'c'.repeat(64)
    try {
      for (const author of [prefix + '01', prefix + '02', prefix + '01']) {
        const result = await sandbox.invoke({
          imports: { 'app/actor': `cas:sha256-${module}` }, builtins: { 'chronolog:sqlite': driver.builtinId },
          moduleSpecifier: 'app/actor', exportName: 'default', method: 'reduce',
          logId: 'd'.repeat(64), state: null, payload: null, topics: {},
          tx: { author, opId, operationId: 'actor-check', authorTimestampMs: 1 },
          cas, casPartition: 'private', readOnly: false, executionState: null, publicOnly: false,
          maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 100_000,
        })
        expect(result).toEqual({ ok: true, value: { ok: true, state: [author, author, opId] } })
      }
    } finally { sandbox.dispose() }
  })
})
