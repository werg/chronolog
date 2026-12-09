import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from './driver.js'

/**
 * sqlite-cas.wasm is Tier 1 WASM: it imports only the Chronolog host functions its C declares and
 * Emscripten's heap growth (no clock, randomness, environment, file system or syscall). Time comes
 * from the operation (`op_time()` through the CAS VFS's xCurrentTime) and `localtime` is UTC,
 * computed inside the module.
 */
const ALLOWED_IMPORTS = [
  'env.emscripten_resize_heap',
  'env.js_cas_filesize', 'env.js_cas_read', 'env.js_cas_truncate', 'env.js_cas_write',
  'env.js_chronolog_author_last_op', 'env.js_chronolog_can', 'env.js_chronolog_history_col',
  'env.js_chronolog_history_count', 'env.js_chronolog_history_num', 'env.js_chronolog_op_outcome',
  'env.js_chronolog_topic_json', 'env.js_chronolog_topic_last_op', 'env.js_chronolog_topic_query',
  'env.js_chronolog_topics_col', 'env.js_chronolog_topics_count', 'env.js_ddl_authorize', 'env.js_progress',
]

describe('sqlite-cas.wasm host imports', () => {
  it('imports exactly the declared Chronolog host functions and heap growth', () => {
    const module = new WebAssembly.Module(readFileSync(new URL('../wasm/sqlite-cas.wasm', import.meta.url)))
    const imports = WebAssembly.Module.imports(module)
    expect(imports.every(i => i.kind === 'function')).toBe(true)
    expect(imports.map(i => `${i.module}.${i.name}`).sort()).toEqual(ALLOWED_IMPORTS)
    const manifest = JSON.parse(readFileSync(new URL('../wasm/manifest.json', import.meta.url), 'utf8')) as { imports: string[] }
    expect([...manifest.imports].sort()).toEqual(ALLOWED_IMPORTS)
  })

  // Answers recorded with the build that still imported the host clock, time zone and environment:
  // the in-module gmtime/localtime and the CAS VFS's clock answer exactly as they did
  it("answers datetime('now') from op_time and localtime as UTC, as before", async () => {
    const driver = await createSqliteCasDriver()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sql = `SELECT datetime('now'), datetime('now','localtime'), datetime('now','utc'), strftime('%s','now'), julianday('now'),
      time('now','localtime'), datetime(-86400*365*80,'unixepoch','localtime'), datetime('1900-02-28 23:59:59','localtime'),
      datetime('2100-03-01 01:02:03','localtime','utc'), datetime('2024-02-29 12:00:00','localtime'),
      date('now','localtime','start of month','+1 month','-1 day'), strftime('%Y-%m-%d %H:%M:%f %w %j','now','localtime'),
      unixepoch('now','localtime')`
    const fixed = ['1890-01-20 00:00:00', '1900-02-28 23:59:59', '2100-03-01 01:02:03', '2024-02-29 12:00:00']
    const expected: [bigint, unknown[]][] = [
      [0n, ['1970-01-01 00:00:00', '1970-01-01 00:00:00', '1970-01-01 00:00:00', '0', 2440587.5, '00:00:00', ...fixed, '1970-01-31', '1970-01-01 00:00:00.000 4 001', 0]],
      [1n, ['1970-01-01 00:00:00', '1970-01-01 00:00:00', '1970-01-01 00:00:00', '0', 2440587.5000000116, '00:00:00', ...fixed, '1970-01-31', '1970-01-01 00:00:00.001 4 001', 0]],
      [1_717_171_717_123n, ['2024-05-31 16:08:37', '2024-05-31 16:08:37', '2024-05-31 16:08:37', '1717171717', 2460462.1726518865, '16:08:37', ...fixed, '2024-05-31', '2024-05-31 16:08:37.123 5 152', 1717171717]],
      [951_782_400_000n, ['2000-02-29 00:00:00', '2000-02-29 00:00:00', '2000-02-29 00:00:00', '951782400', 2451603.5, '00:00:00', ...fixed, '2000-02-29', '2000-02-29 00:00:00.000 2 060', 951782400]],
      [4_102_444_800_999n, ['2100-01-01 00:00:00', '2100-01-01 00:00:00', '2100-01-01 00:00:00', '4102444800', 2488069.5000115624, '00:00:00', ...fixed, '2100-01-31', '2100-01-01 00:00:00.999 5 001', 4102444800]],
      [-1_234_567_890_000n, ['1930-11-18 00:28:30', '1930-11-18 00:28:30', '1930-11-18 00:28:30', '-1234567890', 2426298.519791667, '00:28:30', ...fixed, '1930-11-30', '1930-11-18 00:28:30.000 2 322', -1234567890]],
    ]
    for (const [opTimeMs, row] of expected) {
      const db = driver.openDb({
        dbRoot: null, cas, partition: 'public', actor: 'a'.repeat(3904), opId: '0'.repeat(64), opTimeMs, readOnly: false,
        onMissingCas: hash => { throw new Error(`missing ${hash}`) },
      })
      try {
        expect(db.query(sql, []).rows[0]).toEqual(row)
      } finally {
        db.close()
      }
    }
  })
})
