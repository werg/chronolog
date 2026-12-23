/**
 * Memory one compute worker costs: a worker thread holding a QuickJS sandbox with the SQLite-wasm
 * driver, after it ran reducers (a KV reducer, the standard `chronolog/crdt` module's query, and a SQL
 * reducer that inserted `--rows` rows), against a worker that loaded nothing.
 *
 *   pnpm tsx bench/worker-memory.bench.ts [--workers 1,2,4] [--rows 2000]
 *
 * Per-worker cost is the slope of the process's resident memory over the number of live workers
 * (each idle and garbage-collected when measured), so shared code pages count once.
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import '../tools/lib/contain-tmp.mjs'
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads'
import { getHeapStatistics } from 'node:v8'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore, ContentAddressedStore } from '@chronolog/records'

const arg = (name: string): string | undefined => {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 ? process.argv[i + 1] : undefined
}
const MB = (n: number) => Math.round(n / 2 ** 20 * 10) / 10

if (!isMainThread) {
  const { load, rows } = workerData as { load: boolean; rows: number }
  if (load) {
    const { QuickJsSandbox } = await import('../packages/materializer/src/quickjs-sandbox.js')
    const { standardProgramSource } = await import('../packages/materializer/src/std-modules.js')
    const { createSqliteCasDriver, SQLITE_CAS_BUILTIN_ID } = await import('../packages/sqlite-cas/src/index.js')
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const kv = await cas.put(utf8('export default { reduce(state, tx) { const next = Object.assign({}, state || {}); next[tx.payload.key] = tx.payload.value; return { ok: true, state: next } } }'), [], 'private')
    const sql = await cas.put(utf8(`import { openDb } from 'chronolog:sqlite';
export default { reduce(state, tx) {
  const db = openDb(state);
  db.exec('CREATE TABLE IF NOT EXISTS notes (id TEXT PRIMARY KEY, body TEXT NOT NULL)', [], { mode: 'admin' });
  db.exec('INSERT INTO notes (id, body) VALUES (?, ?)', [tx.payload.key, tx.payload.body], { mode: 'admin' });
  return { ok: true, state: db.commit() };
} }`), [], 'private')
    const std = await cas.put(utf8(await standardProgramSource('chronolog/crdt')), [], 'public')
    const reducer = await cas.put(utf8(await standardProgramSource('chronolog/reducer')), [], 'public')
    const base = {
      builtins: {}, exportName: 'default', logId: 'ab'.repeat(32), topics: {}, cas, casPartition: 'private' as const, readOnly: false,
      executionState: null, publicOnly: false, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 2_000_000,
      tx: { opId: '0'.repeat(64), author: '1'.repeat(64), authorTimestampMs: 1, operationId: 'x' },
    }
    const sandbox = new QuickJsSandbox({ sqliteDriver: await createSqliteCasDriver() })
    let kvState: never = {} as never
    for (let i = 0; i < 50; i++) kvState = ((await sandbox.invoke({ ...base, imports: { 'app/kv': `cas:sha256-${kv}` }, moduleSpecifier: 'app/kv', method: 'reduce', state: kvState, payload: { key: `k${i}`, value: i } })) as unknown as { state: never }).state
    await sandbox.invoke({ ...base, imports: { 'chronolog/crdt': `cas:sha256-${std}`, 'chronolog/reducer': `cas:sha256-${reducer}` }, moduleSpecifier: 'chronolog/crdt', exportName: 'lwwMap', method: 'query', state: { entries: { a: { value: 1, ts: 1, author: '1'.repeat(64) } } }, payload: { key: 'a' }, casPartition: 'public', readOnly: true })
    let sqlState: never = null as never
    for (let i = 0; i < rows; i++) {
      const out = await sandbox.invoke({ ...base, imports: { 'app/sql': `cas:sha256-${sql}` }, moduleSpecifier: 'app/sql', builtins: { 'chronolog:sqlite': SQLITE_CAS_BUILTIN_ID }, method: 'reduce', state: sqlState, payload: { key: `n${i}`, body: `note ${i} ${'lorem ipsum '.repeat(8)}` } }) as unknown as { ok: boolean; state: never }
      if (!out.ok) throw new Error(`sql reduce failed: ${JSON.stringify(out).slice(0, 300)}`)
      sqlState = out.state
    }
    ;(globalThis as { keep?: unknown }).keep = { sandbox, kvState, sqlState }
  }
  ;(globalThis as { gc?: () => void }).gc?.()
  const h = getHeapStatistics()
  const m = process.memoryUsage()
  parentPort!.postMessage({ heapUsed: h.used_heap_size, heapTotal: h.total_heap_size, external: m.external, arrayBuffers: m.arrayBuffers })
  parentPort!.on('message', () => process.exit(0))
} else {
  const counts = (arg('workers') ?? '1,2,4').split(',').map(Number)
  const rows = Number(arg('rows') ?? 2000)
  const settle = async () => { for (let i = 0; i < 3; i++) { (globalThis as { gc?: () => void }).gc?.(); await new Promise(r => setTimeout(r, 300)) } }
  const out: Record<string, unknown>[] = []
  for (const load of [false, true]) {
    for (const k of counts) {
      await settle()
      const before = process.memoryUsage().rss
      const workers: Worker[] = []
      const stats: Record<string, number>[] = []
      for (let i = 0; i < k; i++) {
        const w = new Worker(new URL(import.meta.url), { workerData: { load, rows }, execArgv: process.execArgv.filter(a => a !== '--expose-gc') })
        stats.push(await new Promise<Record<string, number>>((resolve, reject) => { w.once('message', resolve); w.once('error', reject) }))
        workers.push(w)
      }
      await settle()
      const after = process.memoryUsage().rss
      const row = { loaded: load, workers: k, rssDeltaMB: MB(after - before), perWorkerMB: MB((after - before) / k),
        workerHeapUsedMB: MB(stats.reduce((s, x) => s + x['heapUsed']!, 0) / k), workerExternalMB: MB(stats.reduce((s, x) => s + x['external']!, 0) / k) }
      out.push(row)
      console.log(JSON.stringify(row))
      for (const w of workers) { w.postMessage('exit'); await new Promise(r => w.once('exit', r)) }
    }
  }
  console.log('RESULT ' + JSON.stringify({ rows, node: process.version, out }))
}
