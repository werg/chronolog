/** Reproducible opt-in performance comparison for the ordinary chronological, no-consensus path. */
import { performance } from 'node:perf_hooks'
import { utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, generateSigningKeyPair, operationIdDigest, type JsonValue, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from '../packages/materializer/src/kernel.js'

const N = Number(process.env.CHRONOLOG_BENCH_OPERATIONS ?? 96)
const rounds = Number(process.env.CHRONOLOG_BENCH_ROUNDS ?? 7)
if (!Number.isSafeInteger(N) || N < 1 || N > 10_000 || !Number.isSafeInteger(rounds) || rounds < 3 || rounds > 100) throw new Error('BENCH_BUDGET')
const samples: Record<string, number[]> = {}
const key = await generateSigningKeyPair()
let queryId = 0
for (const privateLog of [false, true]) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const module = await cas.put(utf8('export default { reduce(state, tx) { return { ok:true, state: state + tx.payload }; }, query(state, query, ctx) { return { state, views: ctx.views }; } };'), [], 'public')
  const genesis: LogGenesis = { version: 1, privateLog, salt: new Uint8Array(16).fill(83),
    initialTopics: { $reducers: { runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue, imports: { app: 'cas:sha256-' + module }, topics: { value: { module: 'app' } } },
      value: 0, ...(privateLog ? { $keys: { groups: { default: { policy: { maxOpsPerEpoch: 100_000 } } } } } : {}) },
    limits: { maxFuel: 200_000, maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 16 } }
  const seed = new TopicKernel({ genesis, cas })
  const facts: KernelOperationInput[] = Array.from({ length: N }, (_, index) => {
    const core: OperationCore = { version: 1, logId: seed.logId, author: key.publicKeyBytes, operationId: 'request-' + index,
      authorTimestampMs: BigInt(index + 1), nonce: new Uint8Array(16).fill(index % 256), visibility: privateLog ? 'encrypted' : 'public',
      ...(privateLog ? { encryptionContext: { group: 'default', epoch: 0 } } : {}), updates: [{ topic: 'value', input: 1 }] }
    return { core, opId: operationIdDigest(core), verified: true }
  })
  seed.dispose()
  const scope = privateLog ? 'private' : 'public'
  const record = (name: string, value: number, round: number) => { if (round >= 0) (samples[scope + '.' + name] ??= []).push(value) }
  for (let round = -1; round < rounds; round++) {
    const replay = new TopicKernel({ genesis, cas })
    let start = performance.now()
    await replay.materialize(facts)
    record('replay', performance.now() - start, round)
    if (replay.topic('value') !== N) throw new Error('BENCH_REPLAY_MISMATCH')
    start = performance.now()
    for (let index = 0; index < N; index++) await replay.query('value', { queryId: queryId++ })
    record('query', (performance.now() - start) / N, round)
    replay.dispose()
    const append = new TopicKernel({ genesis, cas })
    start = performance.now()
    for (let index = 1; index <= Math.min(N, 32); index++) await append.materialize(facts.slice(0, index))
    record('append', (performance.now() - start) / Math.min(N, 32), round)
    append.dispose()
  }
}
console.log(JSON.stringify({ node: process.version, operations: N, rounds, unit: 'ms',
  results: Object.fromEntries(Object.entries(samples).map(([name, values]) => {
    const sorted = [...values].sort((a, b) => a - b)
    return [name, { minimum: sorted[0], median: sorted[Math.floor(sorted.length / 2)], samples: values }]
  })) }))
