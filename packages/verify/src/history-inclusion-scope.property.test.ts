import { afterEach, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { TopicKernel, putReplayHistory } from '@chronolog/materializer'
import { seedStandardModules } from '@chronolog/materializer/std-modules'
import { DEFAULT_RUNTIME_MANIFEST, generateSigningKeyPair, operationIdDigest, signOperationCore, type LogGenesis, type OperationCore, type SigningKeyPair } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'

const SOURCE = new Uint8Array(32).fill(61)
const SCOPED = ['a', 'b'] as const
const TOPICS = [...SCOPED, 'open'] as const
const kernels: TopicKernel[] = []
afterEach(() => { for (const kernel of kernels.splice(0)) kernel.dispose() })

/**
 * A public log with two disjoint settled topic scopes (`a`, `b`) and one open topic. A history
 * inclusion is one atomic write, so it must obey the rule one operation obeys
 * (`settlement:cross_partition_write`): it is accepted exactly when its sources together write at
 * most one settled scope, and nothing beside that scope when they write one.
 */
async function setup() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const counter = await cas.put(utf8(`export default {
    reduce(state, tx) { return { ok: true, state: { values: [...state.values, tx.payload.value] } } }
  };`), [], 'public')
  const owner: SigningKeyPair = await generateSigningKeyPair()
  const genesis: LogGenesis = {
    version: 1, privateLog: false, salt: new Uint8Array(16).fill(7),
    limits: { maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 1_048_576, maxUpdatesPerOp: 64, maxFuel: 1_000_000 },
    initialTopics: {
      $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: { ...imports, counter: casRef(counter) }, topics: {
        $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
        $forks: { module: 'chronolog/forks', export: 'registeredForks' },
        $seals: { module: 'chronolog/seals', export: 'monotonicSeals' },
        ...Object.fromEntries(TOPICS.map(t => [t, { module: 'counter' }])),
      } },
      $admission: {
        members: { [bytesToHex(owner.publicKeyBytes)]: { publicKey: bytesToHex(owner.publicKeyBytes), reader: true, writer: true, administrator: true, publisher: true } },
        logTargets: { sources: [{ logId: bytesToHex(SOURCE), topics: [...TOPICS], importsOnly: true }] },
        consensusPartitions: Object.fromEntries(SCOPED.map(topic => [topic, {
          format: 'chronolog-consensus-contract/v1', epoch: 0, partition: { kind: 'topics', topics: [topic] },
          verifier: { module: casRef(counter), export: 'verify' }, config: {},
        }])),
      },
      $forks: { forks: {} }, $seals: { reducers: {}, paths: {} },
      ...Object.fromEntries(TOPICS.map(t => [t, { values: [] }])),
    },
  }
  let n = 0
  const sign = async (logId: Uint8Array, updates: OperationCore['updates'], historyRef?: string) => {
    n += 1
    const core: OperationCore = {
      version: 1, logId, author: owner.publicKeyBytes, authorTimestampMs: BigInt(n), operationId: `op-${n}`,
      nonce: new Uint8Array(16).fill(4), visibility: 'public', updates,
      ...(historyRef === undefined ? {} : { historyInclusion: { historyRef } }),
    }
    const signed = await signOperationCore(core, owner.privateKey)
    return { signed, core, opId: operationIdDigest(signed.coreBytes) }
  }
  return { cas, genesis, sign }
}

describe('history inclusion and settled topic scopes (Layer 3)', () => {
  it('accepts an inclusion exactly when one operation with all its writes would pass the scope rule', async () => {
    const h = await setup()
    await fc.assert(fc.asyncProperty(
      fc.array(fc.array(fc.constantFrom(...TOPICS), { minLength: 1, maxLength: 2 }), { minLength: 1, maxLength: 4 }),
      async sources => {
        const kernel = new TopicKernel({ genesis: h.genesis, cas: h.cas })
        kernels.push(kernel)
        const ops = []
        for (const topics of sources) ops.push(await h.sign(SOURCE, [...new Set(topics)].map(topic => ({ topic, input: { value: topic } }))))
        const ref = await putReplayHistory(h.cas, ops, 'public')
        await kernel.materialize([await h.sign(kernel.logId, [], ref)])
        const writes = sources.flatMap(topics => [...new Set(topics)])
        const scopes = new Set<string>(writes.filter(t => t !== 'open'))
        const allowed = scopes.size === 0 || (scopes.size === 1 && (writes.length === 1 || writes.every(t => scopes.has(t))))
        const outcome = kernel.outcomes.at(-1)!
        expect([outcome.outcome, outcome.outcome === 'rejected' ? outcome.rejectionCode : null])
          .toEqual(allowed ? ['accepted', null] : ['rejected', 'settlement:cross_partition_write'])
      },
    ), { numRuns: 25 })
  }, 300_000)
})
