/**
 * Cost of the standard `$admission` gates per operation at membership scale: a log with N members
 * (bucketed keyed map) materializes `ops` application writes from random members. Reports ms/op
 * and the nested-query memo hits (`--no-memo` runs without it, the reference).
 *
 *   pnpm tsx bench/admission-memo.bench.ts --members 5000,10000 --ops 1000 [--no-memo]
 */
import { performance } from 'node:perf_hooks'
import { bytesToHex, perfCounters, resetPerfCounters } from '@chronolog/canonical'
import {
  DEFAULT_GENESIS_LIMITS, DEFAULT_RUNTIME_MANIFEST, encodeLogGenesis, generateEd25519KeyPair, genesisLogId,
  operationIdDigest, signOperationCore, type JsonValue, type LogGenesis, type OperationCore,
} from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, putPackageDag } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from '../packages/materializer/src/kernel.js'
import { seedStandardModules } from '../packages/materializer/src/std-modules.js'

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1]! : fallback
}
const ladder = arg('members', '5000,10000').split(',').map(Number)
const opCount = Number(arg('ops', '1000'))
const writers = Number(arg('writers', '20'))
const memo = !process.argv.includes('--no-memo')

for (const n of ladder) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const std = await seedStandardModules(cas)
  const keys = await Promise.all(Array.from({ length: writers }, () => generateEd25519KeyPair()))
  const members: Record<string, Record<string, JsonValue>> = {}
  const put = (pk: string, rec: JsonValue): void => { (members[pk.slice(0, 2)] ??= {})[pk] = rec }
  for (const k of keys) { const pk = bytesToHex(k.publicKeyBytes); put(pk, { publicKey: pk, wrapKey: 'b'.repeat(64), reader: true, writer: true }) }
  for (let i = keys.length; i < n; i++) {
    const pk = bytesToHex(crypto.getRandomValues(new Uint8Array(32)))
    put(pk, { publicKey: pk, wrapKey: 'c'.repeat(64), reader: true, writer: true })
  }
  const app = await putPackageDag(cas, {
    name: 'kv', builtins: [],
    files: { 'index.js': `export default { reduce(s, tx, ctx) { if (!ctx.can('writer')) return ctx.reject('denied'); return { ok: true, state: (s || 0) + 1 }; } };` },
  })
  const genesis: LogGenesis = {
    version: 1, privateLog: false, limits: DEFAULT_GENESIS_LIMITS, salt: new Uint8Array(16).fill(9),
    initialTopics: {
      $admission: { members, admission: null },
      $reducers: {
        runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue,
        imports: { ...std, '@app/kv': app.ref },
        topics: { $admission: { module: 'chronolog/admission', export: 'attestedAdmission' }, kv: { module: '@app/kv' } },
      },
    },
  }
  const logId = genesisLogId(encodeLogGenesis(genesis))
  const ops: KernelOperationInput[] = []
  for (let i = 0; i < opCount; i++) {
    const kp = keys[i % keys.length]!
    const core: OperationCore = {
      version: 1, logId, author: kp.publicKeyBytes, operationId: `op-${i}`, authorTimestampMs: BigInt(1000 + i),
      nonce: crypto.getRandomValues(new Uint8Array(16)), visibility: 'public', updates: [{ topic: 'kv', input: { i } }],
    }
    const signed = await signOperationCore(core, kp.privateKey)
    ops.push({ opId: operationIdDigest(signed.coreBytes), core })
  }
  const kernel = new TopicKernel({ genesis, cas, nestedQueryMemo: memo })
  try {
    await kernel.materialize(ops.slice(0, 10))
    resetPerfCounters()
    const t0 = performance.now()
    const r = await kernel.materialize(ops)
    const ms = performance.now() - t0
    const c = perfCounters()
    console.log(JSON.stringify({
      members: n, ops: opCount, memo: memo ? 'on' : 'off', msPerOp: +(ms / opCount).toFixed(3),
      accepted: r.outcomes.filter(o => o.outcome === 'accepted').length,
      memoHits: c['vm.query.memo'] ?? 0,
    }))
  } finally {
    kernel.sandbox.dispose()
  }
}
