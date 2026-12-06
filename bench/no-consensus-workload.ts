/** Shared correctness-checked workloads. There are no benchmark branches in production code. */
import { performance } from 'node:perf_hooks'
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, generateSigningKeyPair, operationIdDigest, type JsonValue, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from '../packages/materializer/src/kernel.js'
import { createSqliteCasDriver } from '../packages/sqlite-cas/src/driver.js'

export const implementation = { workload: import.meta.url, protocol: import.meta.resolve('@chronolog/protocol') }
export const operations = ['replay', 'append', 'late', 'query'] as const
export type Work = typeof operations[number]
export async function createWorkload(options: { readonly privateLog: boolean; readonly storage: 'json' | 'sql'; readonly size: number }) {
  const { privateLog, storage, size } = options
  if (!Number.isSafeInteger(size) || size < 8 || size > 10_000) throw new Error('BENCH_SIZE_INVALID')
  const signer = await generateSigningKeyPair(), cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const source = storage === 'json' ? `export default {
    reduce(state, tx) { const next = {...state}; next[tx.payload.key] = (next[tx.payload.key] || 0) + tx.payload.value; return {ok:true,state:next}; },
    query(state, query) { return Object.entries(state).filter(([key]) => key >= query.from).reduce((sum, [,value]) => sum + value, 0); }
  };` : `import { openDb } from 'chronolog:sqlite'; export default {
    reduce(state, tx) { const db = openDb(state); try {
      db.exec('CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, value INTEGER NOT NULL)');
      db.exec('INSERT INTO items VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET value = value + excluded.value', [tx.payload.key, tx.payload.value]);
      return {ok:true,state:db.commit()}; } finally {db.close();} },
    query(state, query) { const db = openDb(state); try { return db.query('SELECT COALESCE(SUM(value),0) FROM items WHERE id >= ?', [query.from]).rows[0][0]; } finally {db.close();} }
  };`
  const app = await cas.put(utf8(source), [], 'public')
  const genesis: LogGenesis = { version: 1, privateLog, salt: new Uint8Array(16).fill(83),
    initialTopics: { $reducers: { runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue, imports: { app: 'cas:sha256-' + app }, topics: { values: { module: 'app' } } },
      values: storage === 'json' ? {} : null, ...(privateLog ? { $keys: { groups: { default: { policy: { maxOpsPerEpoch: 100_000 } } } } } : {}) },
    limits: { maxFuel: 2_000_000, maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 1_048_576, maxUpdatesPerOp: 16 } }
  const kernelOptions = { genesis, cas, ...(storage === 'sql' ? { sqliteDriver: await createSqliteCasDriver() } : {}) }
  const seed = new TopicKernel(kernelOptions), logId = seed.logId
  seed.dispose()
  const fact = (index: number, time: number): KernelOperationInput => {
    const core: OperationCore = { version: 1, logId, author: signer.publicKeyBytes, operationId: 'request-' + index,
      authorTimestampMs: BigInt(time), nonce: new Uint8Array(16).fill(index % 256), visibility: privateLog ? 'encrypted' : 'public',
      ...(privateLog ? { encryptionContext: { group: 'default', epoch: 0 } } : {}),
      updates: [{ topic: 'values', input: { key: 'key-' + String(index % 16).padStart(2, '0'), value: 1 } }] }
    return { core, opId: operationIdDigest(core), verified: true }
  }
  const facts = Array.from({ length: size }, (_, index) => fact(index, 2 * index + 2)), late = fact(size, size + 1)
  let queryNonce = 0
  return { name: `${privateLog ? 'private' : 'public'}.${storage}`, async run(work: Work): Promise<number> {
    const kernel = new TopicKernel(kernelOptions)
    let elapsed = 0, expected = size
    try {
      if (work === 'replay') { const start = performance.now(); await kernel.materialize(facts); elapsed = performance.now() - start }
      if (work === 'append') {
        const count = Math.min(8, size), base = size - count
        await kernel.materialize(facts.slice(0, base))
        const start = performance.now()
        for (let index = base + 1; index <= size; index++) await kernel.materialize(facts.slice(0, index))
        elapsed = (performance.now() - start) / count
      }
      if (work === 'late') {
        await kernel.materialize(facts)
        const start = performance.now(); await kernel.materialize([...facts, late]); elapsed = performance.now() - start
        expected++
      }
      if (work === 'query') {
        await kernel.materialize(facts)
        const start = performance.now()
        for (let index = 0; index < size; index++) await kernel.query('values', { from: index % 2 ? 'key-04' : '', nonce: queryNonce++ })
        elapsed = (performance.now() - start) / size
      }
      const actual = await kernel.query('values', { from: '', nonce: queryNonce++ })
      if (actual !== expected) throw new Error(`BENCH_STATE_MISMATCH:${storage}/${work}:${JSON.stringify(actual)}!=${expected}`)
      return elapsed
    } finally { kernel.dispose() }
  } }
}
